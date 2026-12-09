package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strings"

	"github.com/google/uuid"

	"github.com/shamalawy/ssh-key-manager/backend/internal/audit"
	"github.com/shamalawy/ssh-key-manager/backend/internal/authz"
	"github.com/shamalawy/ssh-key-manager/backend/internal/consumers"
	"github.com/shamalawy/ssh-key-manager/backend/internal/store"
	"github.com/shamalawy/ssh-key-manager/backend/internal/vault"
)

// ConsumerService hands private keys to the systems that use them.
//
// It is the only path other than an explicit reveal by which private key
// material leaves the vault, so it carries the same discipline: the plaintext
// exists for the length of one delivery, is zeroed afterwards, and every
// delivery is audited whether it succeeded or not.
type ConsumerService struct {
	consumers *store.Consumers
	keys      *store.Keys
	keySvc    *KeyService
	registry  *consumers.Registry
	audit     *audit.Logger
	log       *slog.Logger

	// Set when this build can deliver to a machine over SSH. Optional so a
	// ConsumerService can still be wired without the target side of the world.
	targets     *store.Targets
	credentials *store.Credentials
	vault       *vault.Vault
}

// NewConsumerService wires a ConsumerService.
func NewConsumerService(c *store.Consumers, k *store.Keys, keySvc *KeyService, reg *consumers.Registry, a *audit.Logger, log *slog.Logger) *ConsumerService {
	return &ConsumerService{consumers: c, keys: k, keySvc: keySvc, registry: reg, audit: a, log: log}
}

// WithRemoteDelivery lets consumers deliver to machines SKM already knows.
//
// It is separate from the constructor because delivering to a host needs the
// target and credential stores, and a ConsumerService that only writes to Vault
// or a local path has no business holding them.
func (s *ConsumerService) WithRemoteDelivery(t *store.Targets, c *store.Credentials, v *vault.Vault) *ConsumerService {
	s.targets, s.credentials, s.vault = t, c, v
	return s
}

// WithVault sets the vault used to seal HTTP consumer tokens.
func (s *ConsumerService) WithVault(v *vault.Vault) *ConsumerService {
	s.vault = v
	return s
}

func (s *ConsumerService) vaultOrKeyVault() *vault.Vault {
	if s.vault != nil {
		return s.vault
	}
	if s.keySvc != nil {
		return s.keySvc.vault
	}
	return nil
}

func consumerSecretKind(kind string) bool {
	switch kind {
	case store.ConsumerVaultKV, store.ConsumerK8sSecret, store.ConsumerWebhook:
		return true
	default:
		return false
	}
}

func extractConsumerToken(kind string, cfg map[string]any) (map[string]any, string, bool) {
	sanitized := maps.Clone(cfg)
	if sanitized == nil {
		sanitized = map[string]any{}
	}
	if !consumerSecretKind(kind) {
		return sanitized, "", false
	}
	tok, _ := sanitized["token"].(string)
	delete(sanitized, "token")
	if strings.TrimSpace(tok) == "" {
		return sanitized, "", false
	}
	return sanitized, tok, true
}

func redactConsumer(c *store.Consumer) {
	if c == nil || !consumerSecretKind(c.Kind) || c.Config == nil {
		return
	}
	if tok, ok := c.Config["token"].(string); ok {
		if strings.TrimSpace(tok) != "" {
			c.HasSecret = true
		}
		delete(c.Config, "token")
	}
}

// remoteFor resolves the machine a consumer delivers to.
//
// Returns nil when the consumer names no target, which is the normal case: only
// the ssh_file sink needs one, and it reports its own error if it is missing.
func (s *ConsumerService) remoteFor(ctx context.Context, tenantID uuid.UUID, c *store.Consumer) (*consumers.RemoteHost, error) {
	raw, _ := c.Config["target_id"].(string)
	if raw == "" {
		return nil, nil
	}
	if s.targets == nil || s.credentials == nil || s.vault == nil {
		return nil, fmt.Errorf("service: this build cannot deliver to a machine")
	}

	targetID, err := uuid.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("service: consumer %q has an unreadable target_id: %w", c.Name, err)
	}
	target, err := s.targets.Get(ctx, tenantID, targetID)
	if err != nil {
		return nil, err
	}

	remote := &consumers.RemoteHost{
		Address:    target.Address,
		Port:       target.Port,
		HostKeyPin: target.HostKeyPin,
	}
	if u, ok := c.Config["username"].(string); ok && u != "" {
		remote.Username = u
	}
	if sudo, ok := c.Config["use_sudo"].(bool); ok {
		remote.UseSudo = sudo
	}

	if target.CredentialID == nil {
		return nil, fmt.Errorf("service: %s has no credential, so SKM cannot sign in to write the key", target.Name)
	}
	meta, err := s.credentials.Get(ctx, tenantID, *target.CredentialID)
	if err != nil {
		return nil, err
	}
	if remote.Username == "" {
		remote.Username = meta.Username
	}

	// A credential may point at a managed key rather than holding a secret.
	if meta.KeyID != nil {
		priv, err := s.keySvc.PrivateKeyFor(ctx, tenantID, *meta.KeyID)
		if err != nil {
			return nil, fmt.Errorf("service: loading the key behind credential %q: %w", meta.Name, err)
		}
		remote.PrivateKey = priv
		return remote, nil
	}
	if !meta.HasSecret {
		return nil, fmt.Errorf("service: credential %q holds no secret", meta.Name)
	}

	sealed, err := s.credentials.LoadSecret(ctx, tenantID, meta.ID)
	if err != nil {
		return nil, err
	}
	plaintext, err := s.vault.Decrypt(sealed, []byte(meta.ID.String()))
	if err != nil {
		return nil, fmt.Errorf("service: decrypting credential %q: %w", meta.Name, err)
	}
	if meta.Kind == store.CredSSHKey {
		remote.PrivateKey = plaintext
	} else {
		remote.Password = string(plaintext)
		vault.Zero(plaintext)
	}
	return remote, nil
}

// Create registers a private-key sink.
func (s *ConsumerService) Create(ctx context.Context, subject *authz.Subject, c *store.Consumer) (*store.Consumer, error) {
	// Writing a consumer is effectively arranging for a private key to be
	// copied somewhere, so it is gated on the reveal permission rather than on
	// a weaker "config" one.
	if err := subject.Require(authz.PermKeyReveal); err != nil {
		return nil, err
	}
	if _, err := s.registry.Get(c.Kind); err != nil {
		return nil, err
	}

	key, err := s.keys.Get(ctx, subject.TenantID, c.KeyID)
	if err != nil {
		return nil, err
	}
	if !subject.InScope(key.Tags) {
		return nil, fmt.Errorf("%w: key %s", authz.ErrOutOfScope, key.Name)
	}

	if c.ID == uuid.Nil {
		c.ID = uuid.New()
	}
	c.TenantID = subject.TenantID

	sanitizedCfg, rawToken, supplied := extractConsumerToken(c.Kind, c.Config)
	c.Config = sanitizedCfg

	var sealed *vault.Sealed
	if supplied {
		v := s.vaultOrKeyVault()
		if v == nil {
			return nil, vault.ErrSealed
		}
		secret := []byte(rawToken)
		defer vault.Zero(secret)
		sealed, err = v.Encrypt(secret, []byte(c.ID.String()))
		if err != nil {
			return nil, fmt.Errorf("service: sealing consumer token: %w", err)
		}
	}

	created, err := s.consumers.Create(ctx, c, sealed)
	if err != nil {
		return nil, err
	}
	redactConsumer(created)

	s.record(ctx, subject, audit.Event{
		Action:       audit.ActionConsumerAdd,
		ResourceType: "consumer",
		ResourceID:   &created.ID,
		ResourceName: created.Name,
		Outcome:      audit.OutcomeSuccess,
		Detail:       map[string]any{"kind": created.Kind, "key": key.Name},
	})
	return created, nil
}

// List returns the configured sinks.
func (s *ConsumerService) List(ctx context.Context, subject *authz.Subject, keyID *uuid.UUID) ([]store.Consumer, error) {
	if err := subject.Require(authz.PermKeyRead); err != nil {
		return nil, err
	}
	items, err := s.consumers.List(ctx, subject.TenantID, keyID)
	if err != nil {
		return nil, err
	}
	for i := range items {
		redactConsumer(&items[i])
	}
	return items, nil
}

// Get returns a single configured sink.
func (s *ConsumerService) Get(ctx context.Context, subject *authz.Subject, id uuid.UUID) (*store.Consumer, error) {
	if err := subject.Require(authz.PermKeyRead); err != nil {
		return nil, err
	}
	c, err := s.consumers.Get(ctx, subject.TenantID, id)
	if err != nil {
		return nil, err
	}
	redactConsumer(c)
	return c, nil
}

// Update modifies a sink's name, configuration, or enabled flag.
// Requires key.reveal because editing destination settings alters where private keys are sent.
func (s *ConsumerService) Update(ctx context.Context, subject *authz.Subject, id uuid.UUID, name *string, config map[string]any, enabled *bool) (*store.Consumer, error) {
	if err := subject.Require(authz.PermKeyReveal); err != nil {
		return nil, err
	}

	c, err := s.consumers.Get(ctx, subject.TenantID, id)
	if err != nil {
		return nil, err
	}
	key, err := s.keys.Get(ctx, subject.TenantID, c.KeyID)
	if err != nil {
		return nil, err
	}
	if !subject.InScope(key.Tags) {
		return nil, fmt.Errorf("%w: key %s", authz.ErrOutOfScope, key.Name)
	}

	if name != nil {
		trimmed := strings.TrimSpace(*name)
		if trimmed == "" {
			return nil, fmt.Errorf("service: a consumer name is required")
		}
		c.Name = trimmed
	}

	legacySanitized, legacyToken, hasLegacy := extractConsumerToken(c.Kind, c.Config)
	c.Config = legacySanitized

	var replaceSecret bool
	var sealed *vault.Sealed

	if config != nil {
		sanitizedCfg, rawToken, supplied := extractConsumerToken(c.Kind, config)
		c.Config = sanitizedCfg
		if supplied {
			v := s.vaultOrKeyVault()
			if v == nil {
				return nil, vault.ErrSealed
			}
			secret := []byte(rawToken)
			defer vault.Zero(secret)
			sealed, err = v.Encrypt(secret, []byte(c.ID.String()))
			if err != nil {
				return nil, fmt.Errorf("service: sealing consumer token: %w", err)
			}
			replaceSecret = true
		} else if hasLegacy && !c.HasSecret {
			if v := s.vaultOrKeyVault(); v != nil && v.CurrentVersion() > 0 {
				secret := []byte(legacyToken)
				defer vault.Zero(secret)
				sealed, err = v.Encrypt(secret, []byte(c.ID.String()))
				if err != nil {
					return nil, fmt.Errorf("service: sealing consumer token: %w", err)
				}
				replaceSecret = true
			}
		}
	} else if hasLegacy && !c.HasSecret {
		if v := s.vaultOrKeyVault(); v != nil && v.CurrentVersion() > 0 {
			secret := []byte(legacyToken)
			defer vault.Zero(secret)
			sealed, err = v.Encrypt(secret, []byte(c.ID.String()))
			if err != nil {
				return nil, fmt.Errorf("service: sealing consumer token: %w", err)
			}
			replaceSecret = true
		}
	}

	if enabled != nil {
		c.Enabled = *enabled
	}

	updated, err := s.consumers.Update(ctx, c, replaceSecret, sealed)
	if err != nil {
		return nil, err
	}
	redactConsumer(updated)

	s.record(ctx, subject, audit.Event{
		Action:       audit.ActionConsumerUpdate,
		ResourceType: "consumer",
		ResourceID:   &updated.ID,
		ResourceName: updated.Name,
		Outcome:      audit.OutcomeSuccess,
		Detail:       map[string]any{"kind": updated.Kind, "enabled": updated.Enabled},
	})
	return updated, nil
}

// MergeConsumerConfig clones incoming configuration and preserves an existing
// non-empty token when editing non-secret fields omits or leaves it blank.
func MergeConsumerConfig(kind string, existing, incoming map[string]any) map[string]any {
	merged := maps.Clone(incoming)
	if merged == nil {
		merged = map[string]any{}
	}
	switch kind {
	case store.ConsumerVaultKV, store.ConsumerK8sSecret, store.ConsumerWebhook:
		tok, _ := merged["token"].(string)
		if strings.TrimSpace(tok) == "" {
			if prev, ok := existing["token"].(string); ok && strings.TrimSpace(prev) != "" {
				merged["token"] = prev
			}
		}
	}
	return merged
}

// Delete removes a sink.
func (s *ConsumerService) Delete(ctx context.Context, subject *authz.Subject, id uuid.UUID) error {
	if err := subject.Require(authz.PermKeyReveal); err != nil {
		return err
	}
	return s.consumers.Delete(ctx, subject.TenantID, id)
}

// Rebind points a consumer at a new key and delivers it.
//
// Requires key.reveal because rebinding pushes private key material to the
// consumer immediately.
func (s *ConsumerService) Rebind(ctx context.Context, subject *authz.Subject, consumerID, keyID uuid.UUID) error {
	if err := subject.Require(authz.PermKeyReveal); err != nil {
		return err
	}
	return s.rebind(ctx, subject, consumerID, keyID)
}

// RebindForRotation updates an existing consumer to the newly staged rotation
// key. It requires rotation.execute instead of blanket key.reveal so operators
// can run rotations across already-configured consumers without full key-reveal
// privileges.
func (s *ConsumerService) RebindForRotation(ctx context.Context, subject *authz.Subject, consumerID, keyID uuid.UUID) error {
	if err := subject.Require(authz.PermRotationExecute); err != nil {
		return err
	}
	return s.rebind(ctx, subject, consumerID, keyID)
}

// rebind delivers first and records the binding second, so a consumer
// recorded as holding a key it never received never lets a rotation retire the
// old key and break it.
func (s *ConsumerService) rebind(ctx context.Context, subject *authz.Subject, consumerID, keyID uuid.UUID) error {
	c, err := s.consumers.Get(ctx, subject.TenantID, consumerID)
	if err != nil {
		return err
	}

	if err := s.deliver(ctx, subject, c, keyID); err != nil {
		if e := s.consumers.RecordDelivery(ctx, c.ID, err); e != nil {
			s.log.Warn("recording consumer delivery failure", "consumer", c.Name, "error", e)
		}
		return err
	}

	if err := s.consumers.Rebind(ctx, subject.TenantID, consumerID, keyID); err != nil {
		return err
	}
	return s.consumers.RecordDelivery(ctx, c.ID, nil)
}

// Redeliver re-sends a consumer's current key, for recovering a sink that was
// unreachable when the rotation ran.
func (s *ConsumerService) Redeliver(ctx context.Context, subject *authz.Subject, consumerID uuid.UUID) error {
	if err := subject.Require(authz.PermKeyReveal); err != nil {
		return err
	}

	c, err := s.consumers.Get(ctx, subject.TenantID, consumerID)
	if err != nil {
		return err
	}

	err = s.deliver(ctx, subject, c, c.KeyID)
	if e := s.consumers.RecordDelivery(ctx, c.ID, err); e != nil {
		s.log.Warn("recording consumer delivery", "consumer", c.Name, "error", e)
	}
	return err
}

// deliver decrypts the key and hands it to the sink.
func (s *ConsumerService) deliver(ctx context.Context, subject *authz.Subject, c *store.Consumer, keyID uuid.UUID) error {
	sink, err := s.registry.Get(c.Kind)
	if err != nil {
		return err
	}

	key, err := s.keys.Get(ctx, subject.TenantID, keyID)
	if err != nil {
		return err
	}

	if sink.Pull() {
		// Nothing to push. Record the audit entry anyway: the consumer is now
		// entitled to a different key, which is a change worth a trail.
		s.record(ctx, subject, audit.Event{
			Action:       audit.ActionConsumerBind,
			ResourceType: "consumer",
			ResourceID:   &c.ID,
			ResourceName: c.Name,
			Outcome:      audit.OutcomeSuccess,
			Detail:       map[string]any{"kind": c.Kind, "key": key.Name, "mode": "pull"},
		})
		return nil
	}

	privatePEM, err := s.keySvc.PrivateKeyFor(ctx, subject.TenantID, keyID)
	if err != nil {
		return err
	}
	defer vault.Zero(privatePEM)

	remote, err := s.remoteFor(ctx, subject.TenantID, c)
	if err != nil {
		return err
	}
	if remote != nil {
		defer vault.Zero(remote.PrivateKey)
	}

	deliveryCfg := maps.Clone(c.Config)
	if deliveryCfg == nil {
		deliveryCfg = map[string]any{}
	}
	if consumerSecretKind(c.Kind) {
		sealed, err := s.consumers.LoadSecret(ctx, subject.TenantID, c.ID)
		if err == nil {
			v := s.vaultOrKeyVault()
			if v == nil {
				return vault.ErrSealed
			}
			plain, err := v.Decrypt(sealed, []byte(c.ID.String()))
			if err != nil {
				return fmt.Errorf("service: decrypting token for %q: %w", c.Name, err)
			}
			deliveryCfg["token"] = string(plain)
			vault.Zero(plain)
			defer delete(deliveryCfg, "token")
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}

	deliverErr := sink.Deliver(ctx, consumers.Delivery{
		ConsumerName: c.Name,
		KeyName:      key.Name,
		Fingerprint:  key.Fingerprint,
		PublicKey:    key.PublicKey,
		PrivatePEM:   privatePEM,
		Config:       deliveryCfg,
		Remote:       remote,
	})

	outcome := audit.OutcomeSuccess
	detail := map[string]any{"kind": c.Kind, "key": key.Name, "fingerprint": key.Fingerprint}
	if deliverErr != nil {
		outcome = audit.OutcomeFailure
		detail["error"] = deliverErr.Error()
	}

	s.record(ctx, subject, audit.Event{
		Action:       audit.ActionConsumerSend,
		ResourceType: "consumer",
		ResourceID:   &c.ID,
		ResourceName: c.Name,
		Outcome:      outcome,
		Detail:       detail,
	})

	return deliverErr
}

// Kinds lists the sink kinds this build supports.
func (s *ConsumerService) Kinds() []string { return s.registry.Kinds() }

func (s *ConsumerService) record(ctx context.Context, subject *authz.Subject, ev audit.Event) {
	ev.TenantID = subject.TenantID
	ev.ActorType = audit.ActorUser
	ev.ActorID = &subject.UserID
	ev.ActorName = subject.Username
	if _, err := s.audit.Log(ctx, ev); err != nil {
		s.log.Error("writing audit event", "action", ev.Action, "error", err)
	}
}
