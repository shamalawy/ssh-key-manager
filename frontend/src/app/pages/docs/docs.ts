import { ChangeDetectionStrategy, Component, computed, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';

interface DocSectionMeta {
  id: string;
  num: string;
  title: string;
  summary: string;
  keywords: string;
}

const SECTIONS: DocSectionMeta[] = [
  {
    id: 'big-picture',
    num: '01',
    title: 'How SKM works',
    summary: 'System overview, public vs private key split, and core safety guarantees.',
    keywords: 'overview architecture safety snapshot lockout public private postgresql vault',
  },
  {
    id: 'quick-start',
    num: '02',
    title: 'Quick start: 5 steps',
    summary: 'Go from a fresh server to your first verified deploy and backup.',
    keywords: 'onboarding setup 2fa totp server login key deploy backup',
  },
  {
    id: 'keys-lifecycle',
    num: '03',
    title: 'Keys & key lifecycle',
    summary: 'Generating, importing, adopting, tagging, expiring, revealing, and revoking SSH keys.',
    keywords: 'keys ed25519 ecdsa rsa pem import adopt reveal break-glass compromised revoke delete status',
  },
  {
    id: 'servers-connectors',
    num: '04',
    title: 'Servers, connections & connectors',
    summary: 'Connections, managed logins, host key pinning, linux/netdev/git/exec, Ansible & Nornir.',
    keywords: 'servers targets connections credentials ssh password private key sudo host key pin ansible nornir linux netdev git exec',
  },
  {
    id: 'clients-sinks',
    num: '05',
    title: 'Clients (private-key destinations)',
    summary: 'Delivering private keys to Vault, Kubernetes, webhooks, files, and CI pipelines.',
    keywords: 'clients consumers ssh_file vault_kv kubernetes_secret webhook file_drop env_export ssrf https secret',
  },
  {
    id: 'deploy-rollback',
    num: '06',
    title: 'Deploying keys, diffs & rollback',
    summary: 'Dry-run previews, additive vs prune deploys, login verification, snapshots, and rollback.',
    keywords: 'deploy dry-run diff prune verify_auth snapshot rollback coverage state deployed verified failed',
  },
  {
    id: 'rotation-schedules',
    num: '07',
    title: 'Zero-downtime rotation & schedules',
    summary: 'Canary waves, soak windows, approval gates, crash-safe transitions, and cron policies.',
    keywords: 'rotation canary soak approval failure threshold dry run schedule cron policy wave retiring retired',
  },
  {
    id: 'fleet-health-drift',
    num: '08',
    title: 'Fleet health, drift & unmanaged keys',
    summary: 'Checking servers, healing drift, and adopting or ignoring unexpected keys.',
    keywords: 'health drift out of sync in sync reconcile auto_heal report_only unmanaged adopt ignore check',
  },
  {
    id: 'security-permissions',
    num: '09',
    title: 'Security: vault, 2FA, sessions & roles',
    summary: 'Envelope encryption, Argon2id, HttpOnly cookies, step-up MFA, RBAC roles, and API tokens.',
    keywords: 'security vault envelope encryption kek dek aad argon2 totp recovery code cookie step-up rbac role scope token session',
  },
  {
    id: 'operations-audit',
    num: '10',
    title: 'Operations: backups, jobs, audit & webhooks',
    summary: 'Encrypted archives, background job queue, live SSE updates, audit hash chain, and webhooks.',
    keywords: 'backups restore verify download jobs skip locked sse events audit hash chain csv json webhooks signature hmac replay test',
  },
  {
    id: 'api-cli',
    num: '11',
    title: 'Automation: REST API & skmctl CLI',
    summary: 'Using the built-in OpenAPI reference, curl examples, and full CLI parity.',
    keywords: 'api openapi swagger docs curl cli skmctl json credentials clients webhooks targets logins',
  },
];

/**
 * Plain-English, diagram-aided product guide embedded directly in the app so
 * operators do not need external docs or internet access to understand SKM.
 */
@Component({
  selector: 'skm-docs',
  imports: [FormsModule, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  styleUrl: './docs.scss',
  template: `
    <h1>Documentation</h1>
    <p class="intro">
      Plain-English guide to every feature in SKM — with visual diagrams showing how keys, servers,
      clients, rotations, backups, and permissions fit together.
    </p>

    <div class="docs-toolbar">
      <input type="search"
             placeholder="Filter guides (e.g. rotation, envelope, client, rollback, cli)…"
             [ngModel]="query()"
             (ngModelChange)="query.set($event)"
             name="docs-search" />
      @if (query().trim()) {
        <button class="ghost sm" type="button" (click)="query.set('')">Clear</button>
      }
      <span class="spacer"></span>
      <span class="small faint">Showing {{ visibleCount() }} of {{ sections.length }} guides</span>
    </div>

    @if (visibleCount() === 0) {
      <div class="card">
        <div class="empty">
          No guides match "{{ query().trim() }}".
          <button class="ghost sm" type="button" (click)="query.set('')" style="margin-left: 0.4rem;">Show all guides</button>
        </div>
      </div>
    } @else {
      <div class="docs-layout">
        <nav class="toc" aria-label="Documentation sections">
          <div class="toc-title">On this page</div>
          @for (s of visibleSections(); track s.id) {
            <a [href]="'#doc-' + s.id" (click)="jump($event, s.id)">
              <span class="toc-num">{{ s.num }}</span>
              <span>{{ s.title }}</span>
            </a>
          }
        </nav>

        <div class="docs-main">
          <!-- 01. How SKM Works -->
          @if (isVisible('big-picture')) {
            <section id="doc-big-picture" class="card doc-section">
              <div class="doc-head">
                <h2><span class="sec-num">01</span> How SKM works (the big picture)</h2>
                <span class="badge info">Core model</span>
              </div>
              <p class="lead">
                Think of SSH authentication like a padlock and a key. <strong>Servers</strong> hold the
                <strong>padlock</strong> (the public key inside <code>authorized_keys</code>).
                <strong>Clients</strong> hold the <strong>key</strong> (the private key used by CI pipelines,
                scripts, or engineers to sign in). SKM manages both halves in one place so they never drift apart.
              </p>

              <div class="diagram-card">
                <svg viewBox="0 0 860 300" role="img" aria-label="System overview showing UI, REST API, CLI talking to SKM server, PostgreSQL vault, servers receiving public keys, and clients receiving private keys">
                  <defs>
                    <marker id="arr-01" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                      <path d="M 0 1 L 10 5 L 0 9 z" fill="#4b9fff" />
                    </marker>
                    <marker id="arr-ok-01" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                      <path d="M 0 1 L 10 5 L 0 9 z" fill="#3fb950" />
                    </marker>
                    <marker id="arr-warn-01" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                      <path d="M 0 1 L 10 5 L 0 9 z" fill="#d29922" />
                    </marker>
                  </defs>
                  <!-- Operators column -->
                  <rect x="20" y="34" width="185" height="68" rx="8" fill="#151b23" stroke="#262f3d" />
                  <text x="112" y="63" text-anchor="middle" fill="#e6edf3" font-size="14" font-weight="600">Web Browser UI</text>
                  <text x="112" y="83" text-anchor="middle" fill="#8b98a8" font-size="11">HttpOnly Cookie + 2FA</text>

                  <rect x="20" y="122" width="185" height="68" rx="8" fill="#151b23" stroke="#262f3d" />
                  <text x="112" y="151" text-anchor="middle" fill="#e6edf3" font-size="14" font-weight="600">skmctl CLI &amp; CI</text>
                  <text x="112" y="171" text-anchor="middle" fill="#8b98a8" font-size="11">REST API / Bearer Token</text>

                  <!-- SKM Core -->
                  <rect x="275" y="28" width="275" height="175" rx="10" fill="#151b23" stroke="#4b9fff" stroke-width="1.6" />
                  <text x="412" y="56" text-anchor="middle" fill="#4b9fff" font-size="15" font-weight="700">SKM Server (Single Go Binary)</text>
                  <rect x="295" y="72" width="235" height="44" rx="6" fill="#0b0f14" stroke="#262f3d" />
                  <text x="412" y="92" text-anchor="middle" fill="#e6edf3" font-size="12" font-weight="600">Encrypted Vault (Memory KEK)</text>
                  <text x="412" y="108" text-anchor="middle" fill="#8b98a8" font-size="11">Each private key sealed with its own DEK</text>
                  <rect x="295" y="128" width="235" height="58" rx="6" fill="#0b0f14" stroke="#262f3d" />
                  <text x="412" y="148" text-anchor="middle" fill="#e6edf3" font-size="12" font-weight="600">Deploy, Rotation &amp; Drift Engines</text>
                  <text x="412" y="164" text-anchor="middle" fill="#8b98a8" font-size="11">Diff previews · Snapshots · Canary waves</text>
                  <text x="412" y="178" text-anchor="middle" fill="#8b98a8" font-size="11">SSE live updates · Signed webhooks</text>

                  <!-- PostgreSQL -->
                  <rect x="295" y="228" width="235" height="56" rx="8" fill="#151b23" stroke="#262f3d" />
                  <text x="412" y="253" text-anchor="middle" fill="#e6edf3" font-size="13" font-weight="600">PostgreSQL Database</text>
                  <text x="412" y="271" text-anchor="middle" fill="#8b98a8" font-size="11">State · Audit hash chain · Job queue</text>

                  <!-- Servers (Public Key) -->
                  <rect x="630" y="28" width="210" height="106" rx="8" fill="#151b23" stroke="#3fb950" stroke-width="1.5" />
                  <text x="735" y="54" text-anchor="middle" fill="#3fb950" font-size="14" font-weight="700">Servers (Targets)</text>
                  <text x="735" y="75" text-anchor="middle" fill="#e6edf3" font-size="12">Receive PUBLIC key only</text>
                  <text x="735" y="95" text-anchor="middle" fill="#8b98a8" font-size="11">Linux · Switches · Git · Exec</text>
                  <text x="735" y="114" text-anchor="middle" fill="#8b98a8" font-size="11">Snapshots before every write</text>

                  <!-- Clients (Private Key) -->
                  <rect x="630" y="164" width="210" height="114" rx="8" fill="#151b23" stroke="#d29922" stroke-width="1.5" />
                  <text x="735" y="190" text-anchor="middle" fill="#d29922" font-size="14" font-weight="700">Clients (Consumers)</text>
                  <text x="735" y="211" text-anchor="middle" fill="#e6edf3" font-size="12">Receive PRIVATE key securely</text>
                  <text x="735" y="231" text-anchor="middle" fill="#8b98a8" font-size="11">SSH host file · Vault · Kubernetes</text>
                  <text x="735" y="249" text-anchor="middle" fill="#8b98a8" font-size="11">Webhook · Server file · Env script</text>
                  <text x="735" y="266" text-anchor="middle" fill="#8b98a8" font-size="11">Updated before old key retires</text>

                  <!-- Arrows -->
                  <line x1="205" y1="68" x2="270" y2="90" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-01)" />
                  <line x1="205" y1="156" x2="270" y2="145" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-01)" />
                  <line x1="412" y1="203" x2="412" y2="224" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-01)" />
                  <line x1="550" y1="88" x2="625" y2="78" stroke="#3fb950" stroke-width="2.2" marker-end="url(#arr-ok-01)" />
                  <line x1="550" y1="168" x2="625" y2="212" stroke="#d29922" stroke-width="2.2" marker-end="url(#arr-warn-01)" />
                </svg>
                <p class="diagram-caption">
                  Figure 1: SKM stores your keys encrypted in PostgreSQL, installs public keys onto servers,
                  and delivers private keys to automated clients.
                </p>
              </div>

              <div class="rule-grid">
                <div class="mini-card">
                  <h3>1. Never removes before proving</h3>
                  <p>During a rotation, SKM adds the new key first, logs in with it from scratch to prove it works, and only then removes the old one.</p>
                </div>
                <div class="mini-card">
                  <h3>2. Snapshot before every change</h3>
                  <p>Before touching <code>authorized_keys</code>, SKM saves an exact byte-for-byte copy with a checksum so rollback restores it verbatim.</p>
                </div>
                <div class="mini-card">
                  <h3>3. Your manual keys stay untouched</h3>
                  <p>SKM wraps its own lines in markers. Any hand-added keys or comments outside those markers survive every deploy intact.</p>
                </div>
                <div class="mini-card">
                  <h3>4. Built-in lockout guard</h3>
                  <p>SKM refuses to leave a server login with zero working keys unless you explicitly override safety checks.</p>
                </div>
              </div>
            </section>
          }

          <!-- 02. Quick Start -->
          @if (isVisible('quick-start')) {
            <section id="doc-quick-start" class="card doc-section">
              <div class="doc-head">
                <h2><span class="sec-num">02</span> Quick start: 5 steps from zero to protected</h2>
                <span class="badge ok">Getting started</span>
              </div>
              <p class="lead">
                The Overview checklist tracks these five steps automatically. Follow them in order when setting up SKM for the first time.
              </p>

              <div class="diagram-card">
                <svg viewBox="0 0 860 135" role="img" aria-label="Five onboarding steps: 1 Enable 2FA, 2 Add a server, 3 Generate or import a key, 4 Deploy to a server, 5 Take a backup">
                  <defs>
                    <marker id="arr-02" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                      <path d="M 0 1 L 10 5 L 0 9 z" fill="#4b9fff" />
                    </marker>
                  </defs>
                  <rect x="10" y="20" width="146" height="90" rx="8" fill="#151b23" stroke="#262f3d" />
                  <circle cx="32" cy="42" r="11" fill="#1e4a7a" /><text x="32" y="46" text-anchor="middle" fill="#4b9fff" font-size="12" font-weight="700">1</text>
                  <text x="52" y="46" fill="#e6edf3" font-size="13" font-weight="600">Enable 2FA</text>
                  <text x="22" y="70" fill="#8b98a8" font-size="11">Scan QR code &amp;</text>
                  <text x="22" y="86" fill="#8b98a8" font-size="11">save recovery codes</text>

                  <rect x="183" y="20" width="146" height="90" rx="8" fill="#151b23" stroke="#262f3d" />
                  <circle cx="205" cy="42" r="11" fill="#1e4a7a" /><text x="205" y="46" text-anchor="middle" fill="#4b9fff" font-size="12" font-weight="700">2</text>
                  <text x="225" y="46" fill="#e6edf3" font-size="13" font-weight="600">Add server</text>
                  <text x="195" y="70" fill="#8b98a8" font-size="11">Save host, connection,</text>
                  <text x="195" y="86" fill="#8b98a8" font-size="11">and a managed login</text>

                  <rect x="356" y="20" width="146" height="90" rx="8" fill="#151b23" stroke="#262f3d" />
                  <circle cx="378" cy="42" r="11" fill="#1e4a7a" /><text x="378" y="46" text-anchor="middle" fill="#4b9fff" font-size="12" font-weight="700">3</text>
                  <text x="398" y="46" fill="#e6edf3" font-size="13" font-weight="600">Create key</text>
                  <text x="368" y="70" fill="#8b98a8" font-size="11">Generate Ed25519 or</text>
                  <text x="368" y="86" fill="#8b98a8" font-size="11">import existing .pem</text>

                  <rect x="529" y="20" width="146" height="90" rx="8" fill="#151b23" stroke="#262f3d" />
                  <circle cx="551" cy="42" r="11" fill="#1e4a7a" /><text x="551" y="46" text-anchor="middle" fill="#4b9fff" font-size="12" font-weight="700">4</text>
                  <text x="571" y="46" fill="#e6edf3" font-size="13" font-weight="600">Deploy &amp; test</text>
                  <text x="541" y="70" fill="#8b98a8" font-size="11">Check diff preview,</text>
                  <text x="541" y="86" fill="#8b98a8" font-size="11">apply &amp; verify login</text>

                  <rect x="702" y="20" width="148" height="90" rx="8" fill="#151b23" stroke="#3fb950" />
                  <circle cx="724" cy="42" r="11" fill="#1b4721" /><text x="724" y="46" text-anchor="middle" fill="#3fb950" font-size="12" font-weight="700">5</text>
                  <text x="744" y="46" fill="#e6edf3" font-size="13" font-weight="600">Take backup</text>
                  <text x="714" y="70" fill="#8b98a8" font-size="11">Export encrypted file</text>
                  <text x="714" y="86" fill="#8b98a8" font-size="11">&amp; verify passphrase</text>

                  <line x1="158" y1="65" x2="179" y2="65" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-02)" />
                  <line x1="331" y1="65" x2="352" y2="65" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-02)" />
                  <line x1="504" y1="65" x2="525" y2="65" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-02)" />
                  <line x1="677" y1="65" x2="698" y2="65" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-02)" />
                </svg>
              </div>

              <ol class="doc-list">
                <li><strong>Enroll two-factor authentication (2FA):</strong> Open <a routerLink="/settings/account">Settings → Account</a>, scan the QR code with an authenticator app, and save the 10 single-use recovery codes. Sensitive actions (revealing a private key, rolling back a snapshot, creating/restoring a full backup) require a recent 2FA confirmation.</li>
                <li><strong>Register a server and login:</strong> Open <a routerLink="/servers">Servers</a>, click <strong>Add server</strong>, enter the hostname/IP, provide an initial SSH password or <code>.pem</code> key for SKM to connect, and add a login (such as <code>deploy</code> or <code>ubuntu</code>). Click <strong>Check</strong> to pin the server's host key.</li>
                <li><strong>Generate or import a key:</strong> Open <a routerLink="/keys">Keys</a> to generate a fresh <code>ed25519</code> keypair or upload an existing <code>.pem</code> private key file.</li>
                <li><strong>Deploy safely:</strong> Open <a routerLink="/deploy">Deploy</a>, pick your key, tick the server login, click <strong>Preview changes</strong> to review the exact line diff, then click <strong>Deploy</strong>.</li>
                <li><strong>Create a backup:</strong> Open <a routerLink="/settings/backups">Settings → Backups</a> and save an encrypted archive with a strong passphrase stored outside SKM.</li>
              </ol>

              <div class="quick-links">
                <a class="ghost sm" routerLink="/overview">Go to Overview</a>
                <a class="ghost sm" routerLink="/servers">Go to Servers</a>
                <a class="ghost sm" routerLink="/keys">Go to Keys</a>
                <a class="ghost sm" routerLink="/deploy">Go to Deploy</a>
                <a class="ghost sm" routerLink="/settings/backups">Go to Backups</a>
              </div>
            </section>
          }

          <!-- 03. Keys & Key Lifecycle -->
          @if (isVisible('keys-lifecycle')) {
            <section id="doc-keys-lifecycle" class="card doc-section">
              <div class="doc-head">
                <h2><span class="sec-num">03</span> Keys &amp; key lifecycle</h2>
                <span class="badge info">Keys page</span>
              </div>
              <p class="lead">
                Every SSH keypair in SKM tracks its algorithm, compliance status, generation number,
                expiry date, tags, and lifecycle state. Keys can be <strong>generated</strong> inside SKM,
                <strong>imported</strong> from a <code>.pem</code> file, or <strong>adopted</strong> during a server scan.
              </p>

              <div class="diagram-card">
                <svg viewBox="0 0 860 185" role="img" aria-label="Key lifecycle states: staged to active to retiring to retired, with paths to revoked or compromised">
                  <defs>
                    <marker id="arr-03" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                      <path d="M 0 1 L 10 5 L 0 9 z" fill="#4b9fff" />
                    </marker>
                    <marker id="arr-bad-03" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                      <path d="M 0 1 L 10 5 L 0 9 z" fill="#f85149" />
                    </marker>
                  </defs>
                  <rect x="18" y="25" width="128" height="58" rx="8" fill="#151b23" stroke="#262f3d" />
                  <text x="82" y="50" text-anchor="middle" fill="#e6edf3" font-size="13" font-weight="600">staged</text>
                  <text x="82" y="68" text-anchor="middle" fill="#8b98a8" font-size="11">Added alongside old key</text>

                  <rect x="190" y="25" width="140" height="58" rx="8" fill="#151b23" stroke="#3fb950" stroke-width="1.6" />
                  <text x="260" y="50" text-anchor="middle" fill="#3fb950" font-size="13" font-weight="700">active</text>
                  <text x="260" y="68" text-anchor="middle" fill="#8b98a8" font-size="11">Primary key in use</text>

                  <rect x="374" y="25" width="150" height="58" rx="8" fill="#151b23" stroke="#d29922" />
                  <text x="449" y="50" text-anchor="middle" fill="#d29922" font-size="13" font-weight="600">retiring</text>
                  <text x="449" y="68" text-anchor="middle" fill="#8b98a8" font-size="11">Replaced, still removing</text>

                  <rect x="568" y="25" width="130" height="58" rx="8" fill="#151b23" stroke="#262f3d" />
                  <text x="633" y="50" text-anchor="middle" fill="#e6edf3" font-size="13" font-weight="600">retired</text>
                  <text x="633" y="68" text-anchor="middle" fill="#8b98a8" font-size="11">Removed everywhere</text>

                  <rect x="190" y="116" width="165" height="52" rx="8" fill="#151b23" stroke="#f85149" />
                  <text x="272" y="139" text-anchor="middle" fill="#f85149" font-size="13" font-weight="600">revoked / compromised</text>
                  <text x="272" y="156" text-anchor="middle" fill="#8b98a8" font-size="11">Blocked from deployment</text>

                  <rect x="568" y="116" width="130" height="52" rx="8" fill="#151b23" stroke="#262f3d" />
                  <text x="633" y="139" text-anchor="middle" fill="#8b98a8" font-size="13" font-weight="600">deleted</text>
                  <text x="633" y="156" text-anchor="middle" fill="#8b98a8" font-size="11">Private half shredded</text>

                  <line x1="146" y1="54" x2="186" y2="54" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-03)" />
                  <line x1="330" y1="54" x2="370" y2="54" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-03)" />
                  <line x1="524" y1="54" x2="564" y2="54" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-03)" />
                  <line x1="260" y1="83" x2="260" y2="112" stroke="#f85149" stroke-width="1.8" marker-end="url(#arr-bad-03)" />
                  <line x1="633" y1="83" x2="633" y2="112" stroke="#4b9fff" stroke-width="1.8" marker-end="url(#arr-03)" />
                </svg>
                <p class="diagram-caption">
                  Figure 3: A key stays in <strong>retiring</strong> until every server removes it — SKM never marks a key <strong>retired</strong> while a host can still accept it.
                </p>
              </div>

              <ul class="doc-list">
                <li><strong>6 supported algorithms:</strong> <code>ed25519</code> (recommended default), <code>ecdsa-p256</code>, <code>ecdsa-p384</code>, <code>ecdsa-p521</code>, <code>rsa-3072</code>, and <code>rsa-4096</code>. Weak keys are flagged as <em>non-compliant</em> automatically.</li>
                <li><strong>Generate vs Import vs Adopt:</strong> Generated and imported keys store both halves so SKM can deploy, reveal, and rotate them automatically. Keys <em>adopted</em> from an unmanaged scan hold only the public half — SKM can track or remove them, but cannot rotate them into a private-key client.</li>
                <li><strong>Break-glass keys:</strong> Emergency keys tagged <code>break_glass</code> require an extra permission (<code>key.reveal.break_glass</code>) before anyone can view their private key.</li>
                <li><strong>Edit, Reveal, Revoke, Delete:</strong> Reveal requires a recorded audit reason plus fresh 2FA verification (and lets you copy or download the <code>.pem</code> file). Compromised revocations stand out clearly in audit and dashboards. Keys cannot be deleted while still assigned to a server — remove assignments first so nothing disappears silently.</li>
              </ul>
            </section>
          }

          <!-- 04. Servers, Connections & Connectors -->
          @if (isVisible('servers-connectors')) {
            <section id="doc-servers-connectors" class="card doc-section">
              <div class="doc-head">
                <h2><span class="sec-num">04</span> Servers, connections &amp; connectors</h2>
                <span class="badge info">Servers &amp; Connections</span>
              </div>
              <p class="lead">
                A <strong>Server</strong> is any destination where SKM installs <em>public</em> keys. A <strong>Connection</strong>
                stores how SKM signs in to manage that server (separate from the keys SKM manages on it).
                <strong>Logins</strong> (principals) tell SKM which Linux user accounts on that server receive keys.
              </p>

              <div class="diagram-card">
                <svg viewBox="0 0 860 190" role="img" aria-label="How SKM connects: picks stored connection, checks pinned SSH host key, chooses connector (linux, netdev, git, exec), writes to target login">
                  <defs>
                    <marker id="arr-04" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                      <path d="M 0 1 L 10 5 L 0 9 z" fill="#4b9fff" />
                    </marker>
                  </defs>
                  <rect x="16" y="30" width="175" height="125" rx="8" fill="#151b23" stroke="#262f3d" />
                  <text x="103" y="55" text-anchor="middle" fill="#e6edf3" font-size="13" font-weight="600">1. Saved Connection</text>
                  <text x="103" y="78" text-anchor="middle" fill="#8b98a8" font-size="11">• SSH private key (.pem or</text>
                  <text x="103" y="94" text-anchor="middle" fill="#8b98a8" font-size="11">  key managed in SKM)</text>
                  <text x="103" y="114" text-anchor="middle" fill="#8b98a8" font-size="11">• SSH password</text>
                  <text x="103" y="134" text-anchor="middle" fill="#8b98a8" font-size="11">• API token (Git/HTTP)</text>

                  <rect x="232" y="30" width="185" height="125" rx="8" fill="#151b23" stroke="#3fb950" />
                  <text x="324" y="55" text-anchor="middle" fill="#3fb950" font-size="13" font-weight="600">2. Host Key Pinning</text>
                  <text x="324" y="79" text-anchor="middle" fill="#e6edf3" font-size="11">First Check pins fingerprint</text>
                  <text x="324" y="99" text-anchor="middle" fill="#8b98a8" font-size="11">Every future run verifies the</text>
                  <text x="324" y="115" text-anchor="middle" fill="#8b98a8" font-size="11">server identity matches.</text>
                  <text x="324" y="137" text-anchor="middle" fill="#f85149" font-size="11">Mismatch stops immediately.</text>

                  <rect x="458" y="30" width="175" height="125" rx="8" fill="#151b23" stroke="#4b9fff" />
                  <text x="545" y="55" text-anchor="middle" fill="#4b9fff" font-size="13" font-weight="600">3. Connector Type</text>
                  <text x="545" y="79" text-anchor="middle" fill="#e6edf3" font-size="11">linux — authorized_keys</text>
                  <text x="545" y="99" text-anchor="middle" fill="#8b98a8" font-size="11">netdev — Arista / Cisco /</text>
                  <text x="545" y="114" text-anchor="middle" fill="#8b98a8" font-size="11">  Juniper / FortiGate</text>
                  <text x="545" y="134" text-anchor="middle" fill="#8b98a8" font-size="11">git — GitHub/GitLab · exec</text>

                  <rect x="674" y="30" width="170" height="125" rx="8" fill="#151b23" stroke="#262f3d" />
                  <text x="759" y="55" text-anchor="middle" fill="#e6edf3" font-size="13" font-weight="600">4. Managed Logins</text>
                  <text x="759" y="79" text-anchor="middle" fill="#8b98a8" font-size="11">e.g. deploy, ubuntu, root</text>
                  <text x="759" y="99" text-anchor="middle" fill="#8b98a8" font-size="11">Supports optional sudo</text>
                  <text x="759" y="116" text-anchor="middle" fill="#8b98a8" font-size="11">and custom file path per</text>
                  <text x="759" y="132" text-anchor="middle" fill="#8b98a8" font-size="11">managed login.</text>

                  <line x1="191" y1="92" x2="228" y2="92" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-04)" />
                  <line x1="417" y1="92" x2="454" y2="92" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-04)" />
                  <line x1="633" y1="92" x2="670" y2="92" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-04)" />
                </svg>
              </div>

              <ul class="doc-list">
                <li><strong>Host Key Pinning (TOFU):</strong> Running <strong>Check</strong> on a server records its SSH host fingerprint. If a host's fingerprint ever changes unexpectedly, SKM refuses to connect until an operator deliberately clears the pin in <strong>Edit server</strong>.</li>
                <li><strong>Connectors declare what they support:</strong> <code>linux</code> supports full read, write, diff, sudo, verify, and drift detection. <code>netdev</code> manages switch user keys (Arista EOS verified; Cisco IOS-XE &amp; Juniper Junos included). <code>git</code> manages deploy keys over provider APIs. <code>exec</code> runs approved scripts from <code>SKM_EXEC_DIRS</code> (disabled by default).</li>
                <li><strong>Canary flag &amp; tags:</strong> Servers marked as <em>canary</em> receive key rotations in Wave 1 before the rest of your fleet. Tags filter servers for scopes, automation, and policies.</li>
                <li><strong>Ansible &amp; Nornir dynamic inventory:</strong> Copy the inventory URLs from the bottom of <a routerLink="/servers">Servers</a> (optionally adding <code>?tag=prod</code>) with an API token so Ansible/Nornir always stay in sync.</li>
              </ul>
            </section>
          }

          <!-- 05. Clients -->
          @if (isVisible('clients-sinks')) {
            <section id="doc-clients-sinks" class="card doc-section">
              <div class="doc-head">
                <h2><span class="sec-num">05</span> Clients (private-key destinations)</h2>
                <span class="badge warn">Private half</span>
              </div>
              <p class="lead">
                Putting a public key onto a server is only half the story. Whoever runs jobs or scripts
                also needs the matching <em>private</em> key. A <strong>Client</strong> is any destination that receives the private half — and SKM updates it automatically during rotation <strong>before</strong> the old key is removed from servers.
              </p>

              <div class="diagram-card">
                <svg viewBox="0 0 860 175" role="img" aria-label="6 client types receiving a private key before old server keys are retired">
                  <defs>
                    <marker id="arr-05" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                      <path d="M 0 1 L 10 5 L 0 9 z" fill="#d29922" />
                    </marker>
                  </defs>
                  <rect x="20" y="34" width="185" height="106" rx="8" fill="#151b23" stroke="#d29922" stroke-width="1.5" />
                  <text x="112" y="65" text-anchor="middle" fill="#d29922" font-size="14" font-weight="700">New Private Key</text>
                  <text x="112" y="88" text-anchor="middle" fill="#e6edf3" font-size="12">Encrypted inside SKM</text>
                  <text x="112" y="106" text-anchor="middle" fill="#8b98a8" font-size="11">Audit logged &amp; gated by</text>
                  <text x="112" y="122" text-anchor="middle" fill="#8b98a8" font-size="11">key.reveal or rotation</text>

                  <rect x="275" y="16" width="175" height="65" rx="6" fill="#151b23" stroke="#262f3d" />
                  <text x="362" y="40" text-anchor="middle" fill="#e6edf3" font-size="12" font-weight="600">ssh_file (SSH to host)</text>
                  <text x="362" y="58" text-anchor="middle" fill="#8b98a8" font-size="11">Writes mode 0600 file</text>

                  <rect x="275" y="94" width="175" height="65" rx="6" fill="#151b23" stroke="#262f3d" />
                  <text x="362" y="118" text-anchor="middle" fill="#e6edf3" font-size="12" font-weight="600">vault_kv (HashiCorp)</text>
                  <text x="362" y="136" text-anchor="middle" fill="#8b98a8" font-size="11">KV v2 over HTTPS (token sealed)</text>

                  <rect x="470" y="16" width="180" height="65" rx="6" fill="#151b23" stroke="#262f3d" />
                  <text x="560" y="40" text-anchor="middle" fill="#e6edf3" font-size="12" font-weight="600">kubernetes_secret</text>
                  <text x="560" y="58" text-anchor="middle" fill="#8b98a8" font-size="11">Patches Secret (token sealed)</text>

                  <rect x="470" y="94" width="180" height="65" rx="6" fill="#151b23" stroke="#262f3d" />
                  <text x="560" y="118" text-anchor="middle" fill="#e6edf3" font-size="12" font-weight="600">webhook (CI / API)</text>
                  <text x="560" y="136" text-anchor="middle" fill="#8b98a8" font-size="11">Signed POST (bearer sealed)</text>

                  <rect x="670" y="16" width="170" height="65" rx="6" fill="#151b23" stroke="#262f3d" />
                  <text x="755" y="40" text-anchor="middle" fill="#e6edf3" font-size="12" font-weight="600">file_drop</text>
                  <text x="755" y="58" text-anchor="middle" fill="#8b98a8" font-size="11">Writes on SKM host (0600)</text>

                  <rect x="670" y="94" width="170" height="65" rx="6" fill="#151b23" stroke="#262f3d" />
                  <text x="755" y="118" text-anchor="middle" fill="#e6edf3" font-size="12" font-weight="600">env_export (Pull)</text>
                  <text x="755" y="136" text-anchor="middle" fill="#8b98a8" font-size="11">Script fetches on demand</text>

                  <line x1="205" y1="87" x2="270" y2="52" stroke="#d29922" stroke-width="2" marker-end="url(#arr-05)" />
                  <line x1="205" y1="87" x2="270" y2="122" stroke="#d29922" stroke-width="2" marker-end="url(#arr-05)" />
                </svg>
              </div>

              <ul class="doc-list">
                <li><strong>Secret protection:</strong> Tokens entered for <code>vault_kv</code>, <code>kubernetes_secret</code>, and <code>webhook</code> clients are encrypted in the SKM vault immediately, never returned in API responses (only <code>has_secret: true</code>), and stay intact when editing other fields.</li>
                <li><strong>SSRF &amp; TLS safety:</strong> Outbound HTTP clients require <code>https://</code> and block localhost, private, and cloud-metadata IPs by default unless explicitly permitted on the server configuration.</li>
                <li><strong>Bind &amp; Deliver from Deploy:</strong> Under <a routerLink="/deploy">Deploy → Private key → clients</a> you can push or rebind a key across multiple clients in one pass.</li>
              </ul>
            </section>
          }

          <!-- 06. Deploy & Rollback -->
          @if (isVisible('deploy-rollback')) {
            <section id="doc-deploy-rollback" class="card doc-section">
              <div class="doc-head">
                <h2><span class="sec-num">06</span> Deploying keys, diffs &amp; rollback</h2>
                <span class="badge ok">Deployment engine</span>
              </div>
              <p class="lead">
                Deploy compares <em>what you intend</em> (assignments) against <em>what is actually on the server</em>,
                shows a line-by-line preview diff, writes safely with a backup snapshot, and verifies the key can actually log in.
              </p>

              <div class="diagram-card">
                <svg viewBox="0 0 860 155" role="img" aria-label="Deployment workflow: Select key and logins, Preview dry-run diff, Take pre-change snapshot, Write authorized_keys, Test fresh SSH login, or Roll back via snapshot">
                  <defs>
                    <marker id="arr-06" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                      <path d="M 0 1 L 10 5 L 0 9 z" fill="#4b9fff" />
                    </marker>
                    <marker id="arr-warn-06" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                      <path d="M 0 1 L 10 5 L 0 9 z" fill="#d29922" />
                    </marker>
                  </defs>
                  <rect x="12" y="24" width="145" height="64" rx="8" fill="#151b23" stroke="#262f3d" />
                  <text x="84" y="51" text-anchor="middle" fill="#e6edf3" font-size="12" font-weight="600">1. Pick &amp; Preview</text>
                  <text x="84" y="70" text-anchor="middle" fill="#8b98a8" font-size="11">Dry-run diff (+ / -)</text>

                  <rect x="184" y="24" width="148" height="64" rx="8" fill="#151b23" stroke="#262f3d" />
                  <text x="258" y="51" text-anchor="middle" fill="#e6edf3" font-size="12" font-weight="600">2. Snapshot First</text>
                  <text x="258" y="70" text-anchor="middle" fill="#8b98a8" font-size="11">Exact bytes + SHA-256</text>

                  <rect x="359" y="24" width="148" height="64" rx="8" fill="#151b23" stroke="#4b9fff" />
                  <text x="433" y="51" text-anchor="middle" fill="#4b9fff" font-size="12" font-weight="600">3. Safe Rewrite</text>
                  <text x="433" y="70" text-anchor="middle" fill="#8b98a8" font-size="11">Lockout guard checked</text>

                  <rect x="534" y="24" width="148" height="64" rx="8" fill="#151b23" stroke="#3fb950" />
                  <text x="608" y="51" text-anchor="middle" fill="#3fb950" font-size="12" font-weight="600">4. Login Verify</text>
                  <text x="608" y="70" text-anchor="middle" fill="#8b98a8" font-size="11">Fresh SSH auth check</text>

                  <rect x="708" y="24" width="140" height="64" rx="8" fill="#151b23" stroke="#d29922" />
                  <text x="778" y="51" text-anchor="middle" fill="#d29922" font-size="12" font-weight="600">Instant Rollback</text>
                  <text x="778" y="70" text-anchor="middle" fill="#8b98a8" font-size="11">2FA step-up gated</text>

                  <line x1="157" y1="56" x2="180" y2="56" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-06)" />
                  <line x1="332" y1="56" x2="355" y2="56" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-06)" />
                  <line x1="507" y1="56" x2="530" y2="56" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-06)" />
                  <line x1="682" y1="56" x2="704" y2="56" stroke="#d29922" stroke-width="2" stroke-dasharray="4 3" marker-end="url(#arr-warn-06)" />

                  <rect x="184" y="106" width="498" height="34" rx="6" fill="#0b0f14" stroke="#262f3d" />
                  <text x="433" y="127" text-anchor="middle" fill="#8b98a8" font-size="11">Plain-English status badges: <tspan fill="#3fb950">deployed &amp; verified</tspan> · <tspan fill="#e6edf3">deployed</tspan> · <tspan fill="#d29922">not applied</tspan> · <tspan fill="#f85149">failed</tspan></text>
                </svg>
              </div>

              <ul class="doc-list">
                <li><strong>Additive by default:</strong> Deploying only adds assigned keys unless you tick <strong>Remove unassigned keys SKM put there (Prune)</strong>. Hand-added keys outside SKM's markers are never touched either way.</li>
                <li><strong>Test keys by logging in:</strong> Enabled by default so SKM opens a brand-new SSH connection using the deployed private key instead of assuming a written file works (for example, catching bad file permissions or <code>sshd_config</code> rules).</li>
                <li><strong>Snapshots &amp; Rollback:</strong> Every change records a snapshot in <a routerLink="/servers">Server Details</a> and inline after Apply. Restoring a snapshot writes back the exact bytes captured before the change (verified by checksum) and requires fresh 2FA verification.</li>
              </ul>
            </section>
          }

          <!-- 07. Rotation & Schedules -->
          @if (isVisible('rotation-schedules')) {
            <section id="doc-rotation-schedules" class="card doc-section">
              <div class="doc-head">
                <h2><span class="sec-num">07</span> Zero-downtime key rotation &amp; schedules</h2>
                <span class="badge info">Rotation engine</span>
              </div>
              <p class="lead">
                Rotating a key replaces it everywhere it is used without dropping active pipelines or locking you out.
                Every rotation step is saved in PostgreSQL so even if SKM restarts mid-run, workers pick up seamlessly where it left off.
              </p>

              <div class="diagram-card">
                <svg viewBox="0 0 860 190" role="img" aria-label="Rotation state machine: planned, optional approval, Wave 1 canaries stage and verify, Wave 2 fleet stage and verify, promote clients, soak period, retire old key, completed">
                  <defs>
                    <marker id="arr-07" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                      <path d="M 0 1 L 10 5 L 0 9 z" fill="#4b9fff" />
                    </marker>
                  </defs>
                  <!-- Top row: Stages 1-4 -->
                  <rect x="14" y="20" width="142" height="58" rx="7" fill="#151b23" stroke="#262f3d" />
                  <text x="85" y="45" text-anchor="middle" fill="#e6edf3" font-size="12" font-weight="600">1. Plan &amp; Approve</text>
                  <text x="85" y="63" text-anchor="middle" fill="#8b98a8" font-size="11">Resolve targets &amp; clients</text>

                  <rect x="182" y="20" width="150" height="58" rx="7" fill="#151b23" stroke="#4b9fff" />
                  <text x="257" y="45" text-anchor="middle" fill="#4b9fff" font-size="12" font-weight="600">2. Stage New Key</text>
                  <text x="257" y="63" text-anchor="middle" fill="#8b98a8" font-size="11">Both keys live side-by-side</text>

                  <rect x="358" y="20" width="150" height="58" rx="7" fill="#151b23" stroke="#3fb950" />
                  <text x="433" y="45" text-anchor="middle" fill="#3fb950" font-size="12" font-weight="600">3. Verify Auth</text>
                  <text x="433" y="63" text-anchor="middle" fill="#8b98a8" font-size="11">Fresh SSH login succeeds</text>

                  <rect x="534" y="20" width="150" height="58" rx="7" fill="#151b23" stroke="#d29922" />
                  <text x="609" y="45" text-anchor="middle" fill="#d29922" font-size="12" font-weight="600">4. Promote Clients</text>
                  <text x="609" y="63" text-anchor="middle" fill="#8b98a8" font-size="11">Push new private key</text>

                  <rect x="710" y="20" width="136" height="58" rx="7" fill="#151b23" stroke="#262f3d" />
                  <text x="778" y="45" text-anchor="middle" fill="#e6edf3" font-size="12" font-weight="600">5. Soak &amp; Retire</text>
                  <text x="778" y="63" text-anchor="middle" fill="#8b98a8" font-size="11">Remove old key safely</text>

                  <line x1="156" y1="49" x2="178" y2="49" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-07)" />
                  <line x1="332" y1="49" x2="354" y2="49" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-07)" />
                  <line x1="508" y1="49" x2="530" y2="49" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-07)" />
                  <line x1="684" y1="49" x2="706" y2="49" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-07)" />

                  <!-- Bottom guardrail boxes -->
                  <rect x="14" y="106" width="265" height="64" rx="7" fill="#0b0f14" stroke="#262f3d" />
                  <text x="146" y="128" text-anchor="middle" fill="#4b9fff" font-size="12" font-weight="600">Canary Wave &amp; Failure Tolerance</text>
                  <text x="146" y="146" text-anchor="middle" fill="#8b98a8" font-size="11">Wave 1 tests canary servers first. Exceeding</text>
                  <text x="146" y="160" text-anchor="middle" fill="#8b98a8" font-size="11">failure % aborts before touching Wave 2.</text>

                  <rect x="297" y="106" width="266" height="64" rx="7" fill="#0b0f14" stroke="#262f3d" />
                  <text x="430" y="128" text-anchor="middle" fill="#3fb950" font-size="12" font-weight="600">Soak Window (e.g. 24h)</text>
                  <text x="430" y="146" text-anchor="middle" fill="#8b98a8" font-size="11">Both old &amp; new keys stay valid so cached</text>
                  <text x="430" y="160" text-anchor="middle" fill="#8b98a8" font-size="11">jobs finish cleanly before retirement.</text>

                  <rect x="581" y="106" width="265" height="64" rx="7" fill="#0b0f14" stroke="#262f3d" />
                  <text x="713" y="128" text-anchor="middle" fill="#d29922" font-size="12" font-weight="600">Cron Policies + Live Preview</text>
                  <text x="713" y="146" text-anchor="middle" fill="#8b98a8" font-size="11">Rotate keys older than N days matching</text>
                  <text x="713" y="160" text-anchor="middle" fill="#8b98a8" font-size="11">key/target tags on a schedule.</text>
                </svg>
              </div>

              <ul class="doc-list">
                <li><strong>Safe abort at any point:</strong> Aborting stops future stages while leaving staged keys in place so nobody loses access.</li>
                <li><strong>Real-time progress:</strong> Rotation status and per-server step pills update live via Server-Sent Events (SSE) without manual page refreshes.</li>
                <li><strong>Scheduled policies:</strong> Under <a routerLink="/rotation">Rotation → Schedules</a>, define cron schedules with <em>Preview next runs</em>, target tags, key age thresholds, algorithm overrides, canary/failure controls, and optional human approval gates.</li>
              </ul>
            </section>
          }

          <!-- 08. Fleet Health & Drift -->
          @if (isVisible('fleet-health-drift')) {
            <section id="doc-fleet-health-drift" class="card doc-section">
              <div class="doc-head">
                <h2><span class="sec-num">08</span> Fleet health, drift &amp; unmanaged keys</h2>
                <span class="badge warn">Inventory &amp; Drift</span>
              </div>
              <p class="lead">
                Someone logged in by hand and edited <code>authorized_keys</code>? Running a check reads back the actual file
                from every managed server and compares it to SKM's intended state.
              </p>

              <div class="diagram-card">
                <svg viewBox="0 0 860 175" role="img" aria-label="Reconcile checks authorized_keys, compares against desired assignments: Missing or Unexpected triggers report or auto-heal, Unknown lines become Unmanaged keys that can be Adopted or Ignored">
                  <defs>
                    <marker id="arr-08" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                      <path d="M 0 1 L 10 5 L 0 9 z" fill="#4b9fff" />
                    </marker>
                  </defs>
                  <rect x="16" y="45" width="180" height="78" rx="8" fill="#151b23" stroke="#4b9fff" />
                  <text x="106" y="75" text-anchor="middle" fill="#4b9fff" font-size="13" font-weight="600">Check / Reconcile</text>
                  <text x="106" y="95" text-anchor="middle" fill="#8b98a8" font-size="11">Reads live server keys</text>
                  <text x="106" y="110" text-anchor="middle" fill="#8b98a8" font-size="11">(1 host or queued fleet job)</text>

                  <rect x="240" y="18" width="245" height="64" rx="7" fill="#151b23" stroke="#d29922" />
                  <text x="362" y="44" text-anchor="middle" fill="#d29922" font-size="12" font-weight="600">SKM-managed lines differ</text>
                  <text x="362" y="63" text-anchor="middle" fill="#8b98a8" font-size="11">Missing or unexpected SKM keys = Out of sync</text>

                  <rect x="240" y="96" width="245" height="64" rx="7" fill="#151b23" stroke="#262f3d" />
                  <text x="362" y="122" text-anchor="middle" fill="#e6edf3" font-size="12" font-weight="600">Non-SKM lines found on host</text>
                  <text x="362" y="141" text-anchor="middle" fill="#8b98a8" font-size="11">Surfaced under "Keys SKM did not deploy"</text>

                  <rect x="530" y="18" width="310" height="64" rx="7" fill="#151b23" stroke="#3fb950" />
                  <text x="685" y="43" text-anchor="middle" fill="#3fb950" font-size="12" font-weight="600">Fix automatically / Report only</text>
                  <text x="685" y="62" text-anchor="middle" fill="#8b98a8" font-size="11">Auto-heal converges back to desired state cleanly</text>

                  <rect x="530" y="96" width="310" height="64" rx="7" fill="#151b23" stroke="#262f3d" />
                  <text x="685" y="121" text-anchor="middle" fill="#e6edf3" font-size="12" font-weight="600">Adopt or Ignore</text>
                  <text x="685" y="140" text-anchor="middle" fill="#8b98a8" font-size="11">Adopt tracks public key · Ignore marks accounted for</text>

                  <line x1="196" y1="74" x2="236" y2="52" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-08)" />
                  <line x1="196" y1="96" x2="236" y2="124" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-08)" />
                  <line x1="485" y1="50" x2="526" y2="50" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-08)" />
                  <line x1="485" y1="128" x2="526" y2="128" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-08)" />
                </svg>
              </div>

              <p class="small">
                Manage checks and discovered keys on <a routerLink="/servers/health">Servers → Fleet health</a>
                or inside any server's <strong>Details</strong> dialog.
              </p>
            </section>
          }

          <!-- 09. Security -->
          @if (isVisible('security-permissions')) {
            <section id="doc-security-permissions" class="card doc-section">
              <div class="doc-head">
                <h2><span class="sec-num">09</span> Security: vault, 2FA, sessions &amp; roles</h2>
                <span class="badge ok">Defense in depth</span>
              </div>
              <p class="lead">
                SKM protects private keys and server credentials with layered cryptography, short-lived second-factor verification,
                scoped permissions, and browser cookies that JavaScript cannot read.
              </p>

              <div class="diagram-card">
                <svg viewBox="0 0 860 190" role="img" aria-label="Envelope encryption diagram: Master KEK in memory wraps random DEK per secret; DEK encrypts secret bound to row UUID">
                  <defs>
                    <marker id="arr-09" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                      <path d="M 0 1 L 10 5 L 0 9 z" fill="#4b9fff" />
                    </marker>
                  </defs>
                  <rect x="20" y="24" width="210" height="72" rx="8" fill="#151b23" stroke="#4b9fff" />
                  <text x="125" y="49" text-anchor="middle" fill="#4b9fff" font-size="13" font-weight="700">Master Key (KEK)</text>
                  <text x="125" y="69" text-anchor="middle" fill="#e6edf3" font-size="11">Held in server memory only</text>
                  <text x="125" y="84" text-anchor="middle" fill="#8b98a8" font-size="11">(Never stored in database)</text>

                  <rect x="285" y="24" width="235" height="72" rx="8" fill="#151b23" stroke="#3fb950" />
                  <text x="402" y="49" text-anchor="middle" fill="#3fb950" font-size="13" font-weight="700">Per-Secret Data Key (DEK)</text>
                  <text x="402" y="69" text-anchor="middle" fill="#e6edf3" font-size="11">Unique random key per row</text>
                  <text x="402" y="84" text-anchor="middle" fill="#8b98a8" font-size="11">Wrapped by KEK (fast rotation)</text>

                  <rect x="575" y="24" width="265" height="72" rx="8" fill="#151b23" stroke="#d29922" />
                  <text x="707" y="49" text-anchor="middle" fill="#d29922" font-size="13" font-weight="700">AES-256-GCM Ciphertext</text>
                  <text x="707" y="69" text-anchor="middle" fill="#e6edf3" font-size="11">Bound to row UUID via AAD</text>
                  <text x="707" y="84" text-anchor="middle" fill="#8b98a8" font-size="11">Keys · Credentials · Client Tokens</text>

                  <line x1="230" y1="60" x2="281" y2="60" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-09)" />
                  <line x1="520" y1="60" x2="571" y2="60" stroke="#4b9fff" stroke-width="2" marker-end="url(#arr-09)" />

                  <rect x="20" y="114" width="820" height="60" rx="8" fill="#0b0f14" stroke="#262f3d" />
                  <text x="430" y="138" text-anchor="middle" fill="#e6edf3" font-size="12" font-weight="600">5 System Roles: admin · engineer · operator · auditor · viewer</text>
                  <text x="430" y="158" text-anchor="middle" fill="#8b98a8" font-size="11">Tag scopes restrict which servers/keys a user or API token can touch · Step-up 2FA blocks API tokens from reveals &amp; rollbacks</text>
                </svg>
              </div>

              <ul class="doc-list">
                <li><strong>Envelope encryption &amp; Vault seal:</strong> If SKM boots without <code>SKM_MASTER_KEY</code>, the vault stays <em>sealed</em> and /readyz reports not ready. Rotating the KEK in <a routerLink="/settings/vault">Settings → Vault</a> only rewraps DEKs — ciphertexts do not need rewriting.</li>
                <li><strong>Sessions &amp; passwords:</strong> Passwords use Argon2id, sessions live in <code>HttpOnly; SameSite=Lax</code> cookies (never <code>localStorage</code>), changing your password revokes other sessions, and you can inspect or revoke active sessions anytime in <a routerLink="/settings/account">Settings → Account</a>.</li>
                <li><strong>Step-up 2FA:</strong> Revealing a private key, rolling back a snapshot, creating/downloading/restoring full backups, and rotating the master KEK all require a recently verified TOTP code. API tokens cannot execute step-up routes by design.</li>
                <li><strong>Scoped API tokens:</strong> Admins and engineers can mint <code>skmt_...</code> tokens in <a routerLink="/settings/users">Settings → Users &amp; tokens</a> narrowed by permissions, tag scopes, and expiry.</li>
              </ul>
            </section>
          }

          <!-- 10. Operations: Backups, Jobs, Audit & Webhooks -->
          @if (isVisible('operations-audit')) {
            <section id="doc-operations-audit" class="card doc-section">
              <div class="doc-head">
                <h2><span class="sec-num">10</span> Operations: backups, jobs, audit &amp; webhooks</h2>
                <span class="badge info">Operations</span>
              </div>
              <p class="lead">
                Every mutation is tamper-evidently logged, background work coordinates across replicas using PostgreSQL alone,
                and encrypted backups can verify or rebuild an entire installation from scratch.
              </p>

              <div class="diagram-card">
                <svg viewBox="0 0 860 155" role="img" aria-label="Hash-chained audit log linking Event 1 to Event 2 to Event 3 via SHA-256 hashes, plus HMAC-signed webhook delivery">
                  <defs>
                    <marker id="arr-10" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                      <path d="M 0 1 L 10 5 L 0 9 z" fill="#3fb950" />
                    </marker>
                  </defs>
                  <rect x="16" y="20" width="165" height="62" rx="7" fill="#151b23" stroke="#3fb950" />
                  <text x="98" y="45" text-anchor="middle" fill="#e6edf3" font-size="12" font-weight="600">Audit #1 (prev: 000)</text>
                  <text x="98" y="65" text-anchor="middle" fill="#3fb950" font-size="11">hash: 9f1a...</text>

                  <rect x="216" y="20" width="175" height="62" rx="7" fill="#151b23" stroke="#3fb950" />
                  <text x="303" y="45" text-anchor="middle" fill="#e6edf3" font-size="12" font-weight="600">Audit #2 (prev: 9f1a)</text>
                  <text x="303" y="65" text-anchor="middle" fill="#3fb950" font-size="11">hash: c40b...</text>

                  <rect x="426" y="20" width="175" height="62" rx="7" fill="#151b23" stroke="#3fb950" />
                  <text x="513" y="45" text-anchor="middle" fill="#e6edf3" font-size="12" font-weight="600">Audit #3 (prev: c40b)</text>
                  <text x="513" y="65" text-anchor="middle" fill="#3fb950" font-size="11">hash: 7e82...</text>

                  <rect x="636" y="20" width="208" height="62" rx="7" fill="#151b23" stroke="#4b9fff" />
                  <text x="740" y="45" text-anchor="middle" fill="#4b9fff" font-size="12" font-weight="600">Signed Webhooks + SSE</text>
                  <text x="740" y="64" text-anchor="middle" fill="#8b98a8" font-size="11">X-SKM-Signature + retries</text>

                  <line x1="181" y1="51" x2="212" y2="51" stroke="#3fb950" stroke-width="2" marker-end="url(#arr-10)" />
                  <line x1="391" y1="51" x2="422" y2="51" stroke="#3fb950" stroke-width="2" marker-end="url(#arr-10)" />
                  <line x1="601" y1="51" x2="632" y2="51" stroke="#3fb950" stroke-width="2" marker-end="url(#arr-10)" />

                  <rect x="16" y="98" width="828" height="42" rx="6" fill="#0b0f14" stroke="#262f3d" />
                  <text x="430" y="123" text-anchor="middle" fill="#8b98a8" font-size="11">Deleting or editing any historical audit row breaks the chain immediately when running <tspan fill="#e6edf3">Verify chain</tspan>.</text>
                </svg>
              </div>

              <ul class="doc-list">
                <li><strong>Encrypted backups (<a routerLink="/settings/backups">Settings → Backups</a>):</strong> Sealed under your chosen passphrase (separate from the server KEK) so you can restore into a fresh installation. Supports <em>Verify</em> (decrypts every key and checks fingerprints), step-up archive <em>Download</em>, and path-confined <em>Restore</em> (skips keys already present so old keys never overwrite active ones).</li>
                <li><strong>Background jobs (<a routerLink="/settings/jobs">Settings → Jobs</a>):</strong> Uses PostgreSQL <code>FOR UPDATE SKIP LOCKED</code> with heartbeats, leader-elected scheduled jobs, live logs while running, job type filters, and one-click Retry for failed or dead jobs.</li>
                <li><strong>Tamper-evident audit log (<a routerLink="/settings/audit">Settings → Audit trail</a>):</strong> Filter by action, actor, resource type, outcome, or date range, export JSON/CSV, and verify chain integrity anytime.</li>
                <li><strong>Webhooks (<a routerLink="/settings/notifications">Settings → Notifications</a>):</strong> Send HMAC-SHA256 signed event notifications with custom HTTP headers, send a live test delivery, inspect status/response bodies, and replay failed deliveries.</li>
              </ul>
            </section>
          }

          <!-- 11. Automation: REST API & CLI -->
          @if (isVisible('api-cli')) {
            <section id="doc-api-cli" class="card doc-section">
              <div class="doc-head">
                <h2><span class="sec-num">11</span> Automation: REST API &amp; skmctl CLI</h2>
                <span class="badge ok">CLI &amp; OpenAPI</span>
              </div>
              <p class="lead">
                Everything you can click in this web interface is backed by the same REST API and reachable from
                <code>skmctl</code> — ideal for CI/CD, Terraform, and scheduled scripts.
              </p>

              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Command</th>
                      <th>What it does</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr><td class="mono">skmctl keys list|create|import|edit|revoke|delete|reveal</td><td>Full keypair management from terminal or stdin/file</td></tr>
                    <tr><td class="mono">skmctl targets list|add|edit|delete|probe</td><td>Manage servers and check SSH connectivity/pins</td></tr>
                    <tr><td class="mono">skmctl targets logins list|add|edit|delete</td><td>Manage per-server <code>authorized_keys</code> logins</td></tr>
                    <tr><td class="mono">skmctl credentials list|add|edit|delete</td><td>Store connections (secrets via file, stdin, or env)</td></tr>
                    <tr><td class="mono">skmctl clients list|add|edit|deliver|rebind|delete</td><td>Manage private-key clients &amp; trigger deliveries</td></tr>
                    <tr><td class="mono">skmctl deploy --target ID --principal ID [--dry-run] [--prune]</td><td>Preview diff or converge keys on a login</td></tr>
                    <tr><td class="mono">skmctl rotate start|list|show|approve|abort &amp; policy ...</td><td>Drive rotations cleanly (supports <code>--wait</code> in CI)</td></tr>
                    <tr><td class="mono">skmctl drift scan|list|adopt|ignore</td><td>Scan for drift and adopt/ignore discovered keys</td></tr>
                    <tr><td class="mono">skmctl webhooks list|add|enable|disable|test|deliveries|replay</td><td>Manage event webhooks and replay deliveries</td></tr>
                    <tr><td class="mono">skmctl backup create|list|verify|restore &amp; audit list|verify</td><td>Manage encrypted archives and verify audit chain</td></tr>
                    <tr><td class="mono">skmctl users ... &amp; tokens ...</td><td>Administer accounts, roles, and scoped API tokens</td></tr>
                  </tbody>
                </table>
              </div>

              <div class="cli-box">export SKM_SERVER="http://localhost:8090"
export SKM_TOKEN="skmt_your_api_token"
skmctl --json keys list
skmctl rotate start &lt;key-id&gt; --canary-percent 10 --soak-hours 24 --wait</div>

              <div class="callout">
                Explore interactive schemas, response codes, and copyable <code>curl</code> snippets directly in
                <a routerLink="/settings/api">Settings → API</a> or fetch the raw machine-readable
                <a href="/api/v1/openapi.json" target="_blank" rel="noopener">openapi.json</a> spec.
              </div>
            </section>
          }
        </div>
      </div>
    }
  `,
})
export class DocsPage {
  protected readonly sections = SECTIONS;
  protected readonly query = signal('');

  protected readonly visibleSections = computed(() => {
    const q = this.query().trim().toLowerCase();
    if (!q) return this.sections;
    return this.sections.filter(
      (s) =>
        s.title.toLowerCase().includes(q) ||
        s.summary.toLowerCase().includes(q) ||
        s.keywords.toLowerCase().includes(q) ||
        s.num.includes(q),
    );
  });

  protected readonly visibleCount = computed(() => this.visibleSections().length);

  protected isVisible(id: string): boolean {
    return this.visibleSections().some((s) => s.id === id);
  }

  protected jump(ev: Event, id: string): void {
    ev.preventDefault();
    document.getElementById('doc-' + id)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
}
