package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

func targetLoginsCmd(newClientFn func() *client, asJSON *bool) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "logins",
		Aliases: []string{"principals"},
		Short:   "Manage authorized_keys logins on a target",
	}

	list := &cobra.Command{
		Use:   "list <target-id>",
		Short: "List managed logins for a target",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var out struct {
				Items []map[string]any `json:"items"`
			}
			path := "/api/v1/targets/" + url.PathEscape(args[0]) + "/principals"
			if err := newClientFn().do(http.MethodGet, path, nil, &out); err != nil {
				return err
			}
			if *asJSON {
				return writeJSONOut(cmd.OutOrStdout(), out.Items)
			}
			writeTableOut(cmd.OutOrStdout(), out.Items,
				[]string{"id", "username", "authorized_keys_path", "use_sudo", "enabled"},
				[]string{"ID", "USERNAME", "PATH", "SUDO", "ENABLED"})
			return nil
		},
	}

	var (
		addPath string
		addSudo bool
	)
	add := &cobra.Command{
		Use:   "add <target-id> <username>",
		Short: "Add a managed login on a target",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			body := map[string]any{
				"username": args[1],
				"use_sudo": addSudo,
			}
			if addPath != "" {
				body["authorized_keys_path"] = addPath
			}
			var out map[string]any
			path := "/api/v1/targets/" + url.PathEscape(args[0]) + "/principals"
			if err := newClientFn().do(http.MethodPost, path, body, &out); err != nil {
				return err
			}
			if *asJSON {
				return writeJSONOut(cmd.OutOrStdout(), out)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "added login %v (%v)\n", out["username"], out["id"])
			return nil
		},
	}
	add.Flags().StringVar(&addPath, "path", "", "custom authorized_keys file path")
	add.Flags().BoolVar(&addSudo, "sudo", false, "write via sudo")

	var (
		editUsername string
		editPath     string
		editSudo     bool
		editNoSudo   bool
		editEnable   bool
		editDisable  bool
	)
	edit := &cobra.Command{
		Use:   "edit <target-id> <login-id>",
		Short: "Update a managed login on a target",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if editSudo && editNoSudo {
				return errors.New("--sudo and --no-sudo cannot be used together")
			}
			if editEnable && editDisable {
				return errors.New("--enable and --disable cannot be used together")
			}
			body := map[string]any{}
			if cmd.Flags().Changed("username") {
				body["username"] = editUsername
			}
			if cmd.Flags().Changed("path") {
				body["authorized_keys_path"] = editPath
			}
			if editSudo {
				body["use_sudo"] = true
			} else if editNoSudo {
				body["use_sudo"] = false
			}
			if editEnable {
				body["enabled"] = true
			} else if editDisable {
				body["enabled"] = false
			}
			if len(body) == 0 {
				return errors.New("nothing to update; specify --username, --path, --sudo/--no-sudo, or --enable/--disable")
			}

			var out map[string]any
			path := "/api/v1/targets/" + url.PathEscape(args[0]) + "/principals/" + url.PathEscape(args[1])
			if err := newClientFn().do(http.MethodPatch, path, body, &out); err != nil {
				return err
			}
			if *asJSON {
				return writeJSONOut(cmd.OutOrStdout(), out)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "updated login %v (%v)\n", out["username"], out["id"])
			return nil
		},
	}
	edit.Flags().StringVar(&editUsername, "username", "", "replacement username")
	edit.Flags().StringVar(&editPath, "path", "", "replacement authorized_keys path")
	edit.Flags().BoolVar(&editSudo, "sudo", false, "write via sudo")
	edit.Flags().BoolVar(&editNoSudo, "no-sudo", false, "write without sudo")
	edit.Flags().BoolVar(&editEnable, "enable", false, "enable login")
	edit.Flags().BoolVar(&editDisable, "disable", false, "disable login")

	remove := &cobra.Command{
		Use:   "delete <target-id> <login-id>",
		Short: "Stop managing a login on a target",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "/api/v1/targets/" + url.PathEscape(args[0]) + "/principals/" + url.PathEscape(args[1])
			var out map[string]any
			if err := newClientFn().do(http.MethodDelete, path, nil, &out); err != nil {
				return err
			}
			if *asJSON {
				return writeJSONOut(cmd.OutOrStdout(), out)
			}
			fmt.Fprintln(cmd.OutOrStdout(), "removed login from SKM")
			return nil
		},
	}

	cmd.AddCommand(list, add, edit, remove)
	return cmd
}

func credentialsCmd(newClientFn func() *client, asJSON *bool) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "credentials",
		Aliases: []string{"connections"},
		Short:   "Manage target login credentials and connections",
	}

	list := &cobra.Command{
		Use:   "list",
		Short: "List credentials (secrets are never returned)",
		RunE: func(cmd *cobra.Command, args []string) error {
			var out struct {
				Items []map[string]any `json:"items"`
			}
			if err := newClientFn().do(http.MethodGet, "/api/v1/credentials", nil, &out); err != nil {
				return err
			}
			if *asJSON {
				return writeJSONOut(cmd.OutOrStdout(), out.Items)
			}
			writeTableOut(cmd.OutOrStdout(), out.Items,
				[]string{"id", "name", "kind", "username", "has_secret"},
				[]string{"ID", "NAME", "KIND", "USERNAME", "HAS SECRET"})
			return nil
		},
	}

	var (
		addKind       string
		addUsername   string
		addKeyID      string
		addSecretFile string
	)
	add := &cobra.Command{
		Use:   "add <name>",
		Short: "Store a credential",
		Long: "Reads secret material from --secret-file (- for stdin) or SKM_CREDENTIAL_SECRET,\n" +
			"or references a managed key with --key-id (ssh_key only).",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if addKind == "" {
				return errors.New("--kind is required (ssh_key, ssh_password, or api_token)")
			}
			secret, hasSecret, err := readOptionalSecret(cmd.InOrStdin(), addSecretFile, "SKM_CREDENTIAL_SECRET")
			if err != nil {
				return err
			}
			if hasSecret && addKeyID != "" {
				return errors.New("specify either a secret (--secret-file / SKM_CREDENTIAL_SECRET) or --key-id, not both")
			}
			if !hasSecret && addKeyID == "" {
				return errors.New("supply --secret-file, SKM_CREDENTIAL_SECRET, or --key-id")
			}

			body := map[string]any{
				"name":     args[0],
				"kind":     addKind,
				"username": addUsername,
			}
			if addKeyID != "" {
				body["key_id"] = addKeyID
			} else {
				body["secret"] = secret
			}

			var out map[string]any
			if err := newClientFn().do(http.MethodPost, "/api/v1/credentials", body, &out); err != nil {
				return err
			}
			if *asJSON {
				return writeJSONOut(cmd.OutOrStdout(), out)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "created %v (%v)\n", out["name"], out["id"])
			return nil
		},
	}
	add.Flags().StringVar(&addKind, "kind", "", "ssh_key, ssh_password, or api_token (required)")
	add.Flags().StringVar(&addUsername, "username", "", "login username")
	add.Flags().StringVar(&addKeyID, "key-id", "", "managed key ID (ssh_key only)")
	add.Flags().StringVar(&addSecretFile, "secret-file", "", "read secret or private key from file ('-' for stdin)")

	var (
		editName       string
		editUsername   string
		editKeyID      string
		editSecretFile string
		replaceSecret  bool
	)
	edit := &cobra.Command{
		Use:   "edit <credential-id>",
		Short: "Update a stored credential",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			body := map[string]any{}
			if cmd.Flags().Changed("name") {
				body["name"] = editName
			}
			if cmd.Flags().Changed("username") {
				body["username"] = editUsername
			}

			var secret string
			var hasSecret bool
			if cmd.Flags().Changed("secret-file") || replaceSecret {
				var err error
				secret, hasSecret, err = readOptionalSecret(cmd.InOrStdin(), editSecretFile, "SKM_CREDENTIAL_SECRET")
				if err != nil {
					return err
				}
				if !hasSecret {
					return errors.New("no secret read from --secret-file or SKM_CREDENTIAL_SECRET")
				}
			}
			if hasSecret && cmd.Flags().Changed("key-id") {
				return errors.New("specify either a replacement secret or --key-id, not both")
			}
			if hasSecret {
				body["secret"] = secret
			} else if cmd.Flags().Changed("key-id") {
				body["key_id"] = editKeyID
			}
			if len(body) == 0 {
				return errors.New("nothing to update; specify --name, --username, --key-id, or --secret-file/--replace-secret")
			}

			var out map[string]any
			if err := newClientFn().do(http.MethodPatch, "/api/v1/credentials/"+url.PathEscape(args[0]), body, &out); err != nil {
				return err
			}
			if *asJSON {
				return writeJSONOut(cmd.OutOrStdout(), out)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "updated %v (%v)\n", out["name"], out["id"])
			return nil
		},
	}
	edit.Flags().StringVar(&editName, "name", "", "replacement name")
	edit.Flags().StringVar(&editUsername, "username", "", "replacement username")
	edit.Flags().StringVar(&editKeyID, "key-id", "", "bind managed key ID (ssh_key only)")
	edit.Flags().StringVar(&editSecretFile, "secret-file", "", "read replacement secret from file ('-' for stdin)")
	edit.Flags().BoolVar(&replaceSecret, "replace-secret", false, "read replacement secret from SKM_CREDENTIAL_SECRET")

	remove := &cobra.Command{
		Use:   "delete <credential-id>",
		Short: "Delete a stored credential",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := newClientFn().do(http.MethodDelete, "/api/v1/credentials/"+url.PathEscape(args[0]), nil, nil); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "deleted")
			return nil
		},
	}

	cmd.AddCommand(list, add, edit, remove)
	return cmd
}

func clientsCmd(newClientFn func() *client, asJSON *bool) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "clients",
		Aliases: []string{"consumers"},
		Short:   "Manage private-key client sinks",
	}

	var keyFilter string
	list := &cobra.Command{
		Use:   "list",
		Short: "List clients",
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "/api/v1/consumers"
			if keyFilter != "" {
				path += "?key_id=" + url.QueryEscape(keyFilter)
			}
			var out struct {
				Items []map[string]any `json:"items"`
			}
			if err := newClientFn().do(http.MethodGet, path, nil, &out); err != nil {
				return err
			}
			if *asJSON {
				return writeJSONOut(cmd.OutOrStdout(), out.Items)
			}
			writeTableOut(cmd.OutOrStdout(), out.Items,
				[]string{"id", "name", "kind", "enabled", "last_error"},
				[]string{"ID", "NAME", "KIND", "ENABLED", "LAST ERROR"})
			return nil
		},
	}
	list.Flags().StringVar(&keyFilter, "key", "", "filter to clients bound to one key ID")

	var (
		addKind       string
		addKey        string
		addConfig     string
		addConfigFile string
		addDisabled   bool
	)
	add := &cobra.Command{
		Use:   "add <name>",
		Short: "Register a private-key client",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if addKind == "" || addKey == "" {
				return errors.New("both --kind and --key are required")
			}
			cfg, err := parseJSONObject(addConfig, addConfigFile)
			if err != nil {
				return fmt.Errorf("config: %w", err)
			}

			body := map[string]any{
				"name":    args[0],
				"kind":    addKind,
				"key_id":  addKey,
				"config":  cfg,
				"enabled": !addDisabled,
			}
			var out map[string]any
			if err := newClientFn().do(http.MethodPost, "/api/v1/consumers", body, &out); err != nil {
				return err
			}
			if *asJSON {
				return writeJSONOut(cmd.OutOrStdout(), out)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "created %v (%v)\n", out["name"], out["id"])
			return nil
		},
	}
	add.Flags().StringVar(&addKind, "kind", "", "ssh_file, file_drop, webhook, vault_kv, kubernetes_secret, or env_export")
	add.Flags().StringVar(&addKey, "key", "", "bound key ID (required)")
	add.Flags().StringVar(&addConfig, "config", "", "sink configuration as JSON object")
	add.Flags().StringVar(&addConfigFile, "config-file", "", "read sink configuration JSON object from file")
	add.Flags().BoolVar(&addDisabled, "disabled", false, "create in disabled state")

	var (
		editName       string
		editConfig     string
		editConfigFile string
		editEnable     bool
		editDisable    bool
	)
	edit := &cobra.Command{
		Use:   "edit <client-id>",
		Short: "Update a client sink",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if editEnable && editDisable {
				return errors.New("--enable and --disable cannot be used together")
			}
			body := map[string]any{}
			if cmd.Flags().Changed("name") {
				body["name"] = editName
			}
			if cmd.Flags().Changed("config") || cmd.Flags().Changed("config-file") {
				cfg, err := parseJSONObject(editConfig, editConfigFile)
				if err != nil {
					return fmt.Errorf("config: %w", err)
				}
				body["config"] = cfg
			}
			if editEnable {
				body["enabled"] = true
			} else if editDisable {
				body["enabled"] = false
			}
			if len(body) == 0 {
				return errors.New("nothing to update; specify --name, --config/--config-file, or --enable/--disable")
			}

			var out map[string]any
			if err := newClientFn().do(http.MethodPatch, "/api/v1/consumers/"+url.PathEscape(args[0]), body, &out); err != nil {
				return err
			}
			if *asJSON {
				return writeJSONOut(cmd.OutOrStdout(), out)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "updated %v (%v)\n", out["name"], out["id"])
			return nil
		},
	}
	edit.Flags().StringVar(&editName, "name", "", "replacement name")
	edit.Flags().StringVar(&editConfig, "config", "", "replacement configuration JSON object")
	edit.Flags().StringVar(&editConfigFile, "config-file", "", "read replacement configuration JSON object from file")
	edit.Flags().BoolVar(&editEnable, "enable", false, "enable client delivery")
	edit.Flags().BoolVar(&editDisable, "disable", false, "disable client delivery")

	deliver := &cobra.Command{
		Use:   "deliver <client-id>",
		Short: "Deliver the bound private key to a client now",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var out map[string]any
			if err := newClientFn().do(http.MethodPost, "/api/v1/consumers/"+url.PathEscape(args[0])+"/deliver", map[string]any{}, &out); err != nil {
				return err
			}
			if *asJSON {
				return writeJSONOut(cmd.OutOrStdout(), out)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "delivered to %v\n", args[0])
			return nil
		},
	}

	rebind := &cobra.Command{
		Use:   "rebind <client-id> <key-id>",
		Short: "Deliver and bind a different key to a client",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			var out map[string]any
			if err := newClientFn().do(http.MethodPost, "/api/v1/consumers/"+url.PathEscape(args[0])+"/rebind",
				map[string]any{"key_id": args[1]}, &out); err != nil {
				return err
			}
			if *asJSON {
				return writeJSONOut(cmd.OutOrStdout(), out)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "rebound %v to %v\n", args[0], args[1])
			return nil
		},
	}

	remove := &cobra.Command{
		Use:   "delete <client-id>",
		Short: "Delete a client sink",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := newClientFn().do(http.MethodDelete, "/api/v1/consumers/"+url.PathEscape(args[0]), nil, nil); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "deleted")
			return nil
		},
	}

	cmd.AddCommand(list, add, edit, deliver, rebind, remove)
	return cmd
}

func webhooksCmd(newClientFn func() *client, asJSON *bool) *cobra.Command {
	cmd := &cobra.Command{Use: "webhooks", Short: "Manage webhook subscriptions and deliveries"}

	list := &cobra.Command{
		Use:   "list",
		Short: "List webhook subscriptions",
		RunE: func(cmd *cobra.Command, args []string) error {
			var out struct {
				Items []map[string]any `json:"items"`
			}
			if err := newClientFn().do(http.MethodGet, "/api/v1/webhooks", nil, &out); err != nil {
				return err
			}
			if *asJSON {
				return writeJSONOut(cmd.OutOrStdout(), out.Items)
			}
			writeTableOut(cmd.OutOrStdout(), out.Items,
				[]string{"id", "name", "url", "enabled"},
				[]string{"ID", "NAME", "URL", "ENABLED"})
			return nil
		},
	}

	var (
		addURL      string
		addEvents   []string
		addHeaders  []string
		addDisabled bool
	)
	add := &cobra.Command{
		Use:   "add <name>",
		Short: "Subscribe a webhook endpoint",
		Long: "Optional signing secret can be passed via SKM_WEBHOOK_SECRET; when omitted,\n" +
			"the server generates one and returns it once.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if addURL == "" {
				return errors.New("--url is required")
			}
			headers := map[string]string{}
			for _, h := range addHeaders {
				k, v, ok := strings.Cut(h, ":")
				if !ok || strings.TrimSpace(k) == "" {
					return fmt.Errorf("invalid header %q; expected 'Name: Value'", h)
				}
				headers[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
			body := map[string]any{
				"name":    args[0],
				"url":     addURL,
				"events":  addEvents,
				"enabled": !addDisabled,
			}
			if len(headers) > 0 {
				body["headers"] = headers
			}
			if secret := os.Getenv("SKM_WEBHOOK_SECRET"); secret != "" {
				body["secret"] = secret
			}

			var out map[string]any
			if err := newClientFn().do(http.MethodPost, "/api/v1/webhooks", body, &out); err != nil {
				return err
			}
			if *asJSON {
				return writeJSONOut(cmd.OutOrStdout(), out)
			}
			if hook, ok := out["webhook"].(map[string]any); ok {
				fmt.Fprintf(cmd.OutOrStdout(), "created %v (%v)\n", hook["name"], hook["id"])
			}
			if sec, ok := out["secret"].(string); ok && sec != "" {
				fmt.Fprintf(cmd.ErrOrStderr(), "signing secret (shown once): %s\n", sec)
			}
			return nil
		},
	}
	add.Flags().StringVar(&addURL, "url", "", "destination HTTPS URL (required)")
	add.Flags().StringSliceVar(&addEvents, "event", nil, "event types to receive (repeatable; empty for all)")
	add.Flags().StringArrayVar(&addHeaders, "header", nil, "custom HTTP header 'Name: Value' (repeatable)")
	add.Flags().BoolVar(&addDisabled, "disabled", false, "create in disabled state")

	setWebhookEnabled := func(enabled bool, use, short string) *cobra.Command {
		return &cobra.Command{
			Use:   use,
			Short: short,
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				var out map[string]any
				if err := newClientFn().do(http.MethodPatch, "/api/v1/webhooks/"+url.PathEscape(args[0]),
					map[string]any{"enabled": enabled}, &out); err != nil {
					return err
				}
				if *asJSON {
					return writeJSONOut(cmd.OutOrStdout(), out)
				}
				fmt.Fprintf(cmd.OutOrStdout(), "webhook %v enabled=%v\n", out["name"], out["enabled"])
				return nil
			},
		}
	}
	enable := setWebhookEnabled(true, "enable <webhook-id>", "Enable a webhook subscription")
	disable := setWebhookEnabled(false, "disable <webhook-id>", "Disable a webhook subscription")

	testCmd := &cobra.Command{
		Use:   "test <webhook-id>",
		Short: "Send a test event immediately",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var out map[string]any
			if err := newClientFn().do(http.MethodPost, "/api/v1/webhooks/"+url.PathEscape(args[0])+"/test", map[string]any{}, &out); err != nil {
				return err
			}
			return writeJSONOut(cmd.OutOrStdout(), out)
		},
	}

	var (
		delWebhook string
		delLimit   int
	)
	deliveries := &cobra.Command{
		Use:   "deliveries",
		Short: "List recent webhook delivery attempts",
		RunE: func(cmd *cobra.Command, args []string) error {
			q := url.Values{}
			if delWebhook != "" {
				q.Set("webhook_id", delWebhook)
			}
			if delLimit > 0 {
				q.Set("limit", strconv.Itoa(delLimit))
			}
			path := "/api/v1/webhooks/deliveries"
			if enc := q.Encode(); enc != "" {
				path += "?" + enc
			}
			var out struct {
				Items []map[string]any `json:"items"`
			}
			if err := newClientFn().do(http.MethodGet, path, nil, &out); err != nil {
				return err
			}
			if *asJSON {
				return writeJSONOut(cmd.OutOrStdout(), out.Items)
			}
			writeTableOut(cmd.OutOrStdout(), out.Items,
				[]string{"id", "webhook_name", "event", "state", "status_code", "attempts"},
				[]string{"ID", "WEBHOOK", "EVENT", "STATE", "STATUS", "TRIES"})
			return nil
		},
	}
	deliveries.Flags().StringVar(&delWebhook, "webhook", "", "filter to one webhook ID")
	deliveries.Flags().IntVar(&delLimit, "limit", 0, "maximum deliveries to return")

	replay := &cobra.Command{
		Use:   "replay <delivery-id>",
		Short: "Re-queue a webhook delivery",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var out map[string]any
			if err := newClientFn().do(http.MethodPost, "/api/v1/webhooks/deliveries/"+url.PathEscape(args[0])+"/replay", map[string]any{}, &out); err != nil {
				return err
			}
			if *asJSON {
				return writeJSONOut(cmd.OutOrStdout(), out)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "queued delivery %v for replay\n", args[0])
			return nil
		},
	}

	remove := &cobra.Command{
		Use:   "delete <webhook-id>",
		Short: "Delete a webhook subscription",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := newClientFn().do(http.MethodDelete, "/api/v1/webhooks/"+url.PathEscape(args[0]), nil, nil); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "deleted")
			return nil
		},
	}

	cmd.AddCommand(list, add, enable, disable, testCmd, deliveries, replay, remove)
	return cmd
}

func readOptionalSecret(stdin io.Reader, filePath, envName string) (string, bool, error) {
	if filePath == "-" {
		raw, err := io.ReadAll(stdin)
		if err != nil {
			return "", false, err
		}
		return strings.TrimRight(string(raw), "\r\n"), true, nil
	}
	if filePath != "" {
		raw, err := os.ReadFile(filePath)
		if err != nil {
			return "", false, err
		}
		return strings.TrimRight(string(raw), "\r\n"), true, nil
	}
	if v := os.Getenv(envName); v != "" {
		return v, true, nil
	}
	return "", false, nil
}

func parseJSONObject(raw, filePath string) (map[string]any, error) {
	if raw != "" && filePath != "" {
		return nil, errors.New("specify either --config or --config-file, not both")
	}
	var data []byte
	if filePath != "" {
		var err error
		data, err = os.ReadFile(filePath)
		if err != nil {
			return nil, err
		}
	} else if raw != "" {
		data = []byte(raw)
	} else {
		return map[string]any{}, nil
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	if out == nil {
		return map[string]any{}, nil
	}
	return out, nil
}
