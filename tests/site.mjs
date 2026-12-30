// A disposable LimeSurvey with its MariaDB and OpenLDAP, in Docker, with the plugin of this repository installed.
import { execFile } from 'node:child_process';
import { createHmac, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
// Another copy of the plugin can be tested, as the one of an earlier version
const PLUGIN = process.env.PLUGIN_FOLDER || join(HERE, '..', 'AuthLDAPExtended');
const ROOT = '/srv/limesurvey';
const UPLOADED = `${ROOT}/upload/plugins/AuthLDAPExtended`;
export const PEOPLE = 'ou=people,dc=example,dc=com';
export const TOTP_SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Runs a program without a shell, with some text as its input */
export function run(command, args, input = '') {
  return new Promise((resolve, reject) => {
    const child = execFile(command, args, { maxBuffer: 64 * 1024 * 1024 }, (error, stdout, stderr) => {
      error ? reject(new Error(`${command} ${args.slice(0, 4).join(' ')}: ${(stderr || error.message).slice(0, 600)}`)) : resolve(stdout);
    });
    child.stdin.on('error', () => {});
    child.stdin.end(input);
  });
}

/** Code of an authentication app */
export function totp(secret = TOTP_SECRET, time = Date.now()) {
  const bits = [...secret].map((c) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('');
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(time / 30000)));
  const mac = createHmac('sha1', key).update(counter).digest();
  return String((mac.readUInt32BE(mac[19] & 15) & 0x7fffffff) % 1000000).padStart(6, '0');
}

const decode = (html) => html.replace(/&quot;/g, '"').replace(/&#0?39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
const attribute = (tag, name) => { const m = tag.match(new RegExp(`\\s${name}\\s*=\\s*("([^"]*)"|'([^']*)')`, 'i')); return m ? decode(m[2] ?? m[3]) : null; };

/** A browser without JavaScript: cookies, redirects and forms */
export class Visitor {
  constructor(site) { this.site = site; this.cookies = {}; }

  async request(url, options = {}) {
    const address = new URL(url, `${this.site.url}/index.php/`);
    const headers = { ...options.headers, cookie: Object.entries(this.cookies).map(([k, v]) => `${k}=${v}`).join('; ') };
    const response = await fetch(address, { ...options, headers, redirect: 'manual' });
    for (const cookie of response.headers.getSetCookie()) {
      const [, name, value] = cookie.match(/^([^=]+)=([^;]*)/);
      this.cookies[name] = value;
    }
    const page = { status: response.status, url: address.pathname + address.search, location: response.headers.get('location'), html: await response.text() };
    page.statuses = [page.status];
    if (page.location && !options.stay) {
      const next = await this.request(new URL(page.location, address).href);
      next.statuses.unshift(page.status);
      return next;
    }
    return page;
  }

  post(url, fields, options = {}) {
    return this.request(url, { ...options, method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', ...options.headers }, body: new URLSearchParams(fields).toString() });
  }

  /** Installs or updates a plugin in the Plugin Manager. Gives the page with the result */
  async installZip(file) {
    const list = await this.request('admin/pluginmanager/sa/index');
    const body = new FormData();
    body.set('YII_CSRF_TOKEN', Visitor.token(list));
    body.set('the_file', new Blob([readFileSync(file)], { type: 'application/zip' }), 'plugin.zip');
    const confirm = await this.request('admin/pluginmanager/sa/upload', { method: 'POST', body });
    return this.post('admin/pluginmanager/sa/installUploadedPlugin', Visitor.form(confirm, 'isUpdate'));
  }

  /** The CSRF token of LimeSurvey */
  static token(page) {
    const input = page.html.match(/<input[^>]*name="YII_CSRF_TOKEN"[^>]*>/);
    return (input && attribute(input[0], 'value')) || page.html.match(/csrfToken"?\s*:\s*"([^"]+)"/)?.[1] || '';
  }

  /** What a browser would send of the form that has a field with this name */
  static form(page, field) {
    const html = page.html.match(/<form[\s\S]*?<\/form>/g)?.find((f) => f.includes(`name="${field}"`)) ?? '';
    const fields = [];
    for (const [tag] of html.matchAll(/<input[^>]*>/g)) {
      const type = (attribute(tag, 'type') ?? 'text').toLowerCase();
      const name = attribute(tag, 'name');
      if (!name || ['submit', 'button', 'reset', 'file'].includes(type)) continue;
      if (['checkbox', 'radio'].includes(type) && !/\schecked/i.test(tag)) continue;
      fields.push([name, attribute(tag, 'value') ?? (type === 'checkbox' ? 'on' : '')]);
    }
    for (const [all, tag] of html.matchAll(/(<select[^>]*>)[\s\S]*?<\/select>/g)) {
      const option = all.match(/<option[^>]*\sselected[^>]*>/) ?? all.match(/<option[^>]*>/);
      if (attribute(tag, 'name')) fields.push([attribute(tag, 'name'), option ? attribute(option[0], 'value') ?? '' : '']);
    }
    return fields;
  }

  /**
   * Logs in with the login page.
   * @returns {Promise<{in: boolean, error: string, status: number, page: object}>}
   */
  async login(user, password = this.site.password, { method = 'AuthLDAPExtended', extra = {}, query = '' } = {}) {
    const form = await this.request('admin/authentication/sa/login');
    const page = await this.post(`admin/authentication/sa/login${query}`, {
      YII_CSRF_TOKEN: Visitor.token(form), authMethod: method, user, password, loginlang: 'default', action: 'login', login_submit: 'login', ...extra,
    });
    const text = page.html.replace(/<script[\s\S]*?<\/script>/g, ' ').replace(/<style[\s\S]*?<\/style>/g, ' ');
    const alerts = [...text.matchAll(/<div[^>]*class="[^"]*alert[^"]*"[^>]*>([\s\S]*?)<\/div>/g)].map((m) => decode(m[1].replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim());
    const status = Math.max(...page.statuses);
    return { in: await this.isIn(), error: status >= 500 ? `HTTP ${status} ${text.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 300)}` : alerts.join(' | '), status, page };
  }

  /** Whether the administration opens, instead of the login page */
  async isIn() {
    const page = await this.request('admin/index');
    return page.status === 200 && !page.url.includes('authentication/sa/login') && !page.html.includes('name="login_submit"');
  }
}

export class Site {
  /** @param {{version: string, php?: string, port: number}} options version is a tag of LimeSurvey, as 7.16.0+261221 */
  constructor({ version, php = '8.3', port }) {
    Object.assign(this, { version, php, port, url: `http://localhost:${port}` });
    this.name = `ldapextended-test-${port}`;
    this.image = `ldapextended-test:${version.replace('+', '-')}-php${php}`;
    [this.major, this.minor] = version.split('.').map(Number);
  }

  /** Since 7.12, LimeSurvey asks for the code of the second factor in a second page */
  get asksSecondFactor() { return this.major > 7 || (this.major === 7 && this.minor >= 12); }

  exec(args, input = '') { return run('docker', ['exec', '-i', `${this.name}-web`, ...args], input); }

  async build() {
    if (!process.argv.includes('--build') && (await run('docker', ['images', '-q', this.image])).trim()) return;
    const source = process.env.LS_SOURCES ? join(process.env.LS_SOURCES, `ls-${this.version.split('+')[0]}`) : join(HERE, '.work', this.version);
    if (!existsSync(source)) {
      mkdirSync(source, { recursive: true });
      await run('curl', ['-sfL', '-o', `${source}.tar.gz`, `https://github.com/LimeSurvey/LimeSurvey/archive/refs/tags/${encodeURIComponent(this.version)}.tar.gz`]);
      await run('tar', ['xzf', `${source}.tar.gz`, '--strip-components=1', '-C', source]);
    }
    writeFileSync(join(source, '.dockerignore'), 'tests\ndocs\n');
    await run('docker', ['build', '-q', '-t', this.image, '--build-arg', `PHP=${this.php}`, '-f', join(HERE, 'site', 'Dockerfile'), source]);
  }

  /** Uses the site that an earlier run left with --keep */
  async reuse() {
    this.password = (await this.exec(['cat', '/tmp/password']).catch(() => '')).trim();
    if (!this.password) return false;
    for (const script of ['second_factor_key.php']) await run('docker', ['cp', join(HERE, 'site', script), `${this.name}-web:/tmp/${script}`]);
    await this.installPlugin();
    await this.look();
    return true;
  }

  async look() {
    this.pluginId = Number((await this.rows(`SELECT id FROM lime_plugins WHERE name = 'AuthLDAPExtended'`))[0][0]);
    this.hasStatus = (await this.rows(`SHOW COLUMNS FROM lime_users LIKE 'user_status'`)).length > 0;
    this.lastUid = 1;
  }

  async start() {
    await this.stop();
    this.password = randomBytes(12).toString('hex');
    const web = `${this.name}-web`;
    const file = (name) => readFileSync(join(HERE, 'site', name), 'utf8').replaceAll('@PASSWORD@', this.password);
    await run('docker', ['network', 'create', this.name]);
    await Promise.all([
      run('docker', ['run', '-d', '--name', `${this.name}-db`, '--network', this.name, '--network-alias', 'db', '--tmpfs', '/var/lib/mysql', '-e', 'MARIADB_DATABASE=limesurvey', '-e', 'MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1', 'mariadb:11.4']),
      run('docker', ['run', '-d', '--name', web, '--network', this.name, '--hostname', 'localhost', '-p', `127.0.0.1:${this.port}:80`, '-e', 'PHP_CLI_SERVER_WORKERS=4', this.image, 'php', '-S', '0.0.0.0:80', '-t', ROOT]),
    ]);
    await run('docker', ['cp', join(HERE, 'site', 'config.php'), `${web}:${ROOT}/application/config/config.php`]);
    await run('docker', ['cp', join(HERE, 'site', 'allowed_hosts.php'), `${web}:${ROOT}/application/config/allowed_hosts.php`]);
    for (const script of ['second_factor_key.php', 'ad_proxy.php']) await run('docker', ['cp', join(HERE, 'site', script), `${web}:/tmp/${script}`]);
    await this.exec(['sh', '-c', `openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout /tmp/ldap.key -out /tmp/ldap.crt 2>/dev/null; echo 'TLS_CACERT /tmp/ldap.crt' > /etc/ldap/ldap.conf; mkdir -p /var/lib/ldap-tests /var/lib/ldap-notls; cat > /etc/ldap/tests.conf; grep -v ^TLS /etc/ldap/tests.conf | sed 's#/var/lib/ldap-tests#/var/lib/ldap-notls#; s#/tmp/slapd.pid#/tmp/slapd2.pid#' > /etc/ldap/notls.conf`], file('slapd.conf'));
    const base = 'dn: dc=example,dc=com\nobjectClass: dcObject\nobjectClass: organization\no: Example\ndc: example\n';
    await this.exec(['slapadd', '-f', '/etc/ldap/tests.conf'], base);
    await run('docker', ['exec', '-d', web, 'slapd', '-f', '/etc/ldap/tests.conf', '-h', 'ldap://:389 ldaps://:636', '-d', '0']);
    await run('docker', ['exec', '-d', web, 'php', '/tmp/ad_proxy.php']);
    // Another server, without TLS
    await run('docker', ['exec', '-d', web, 'slapd', '-f', '/etc/ldap/notls.conf', '-h', 'ldap://:3890', '-d', '0']);
    for (let i = 0; i < 240; i++) {
      if (await run('docker', ['exec', `${this.name}-db`, 'mariadb', '-uroot', '-h', '127.0.0.1', '-e', 'SELECT 1', 'limesurvey']).then(() => true, () => false)) break;
      await sleep(500);
    }
    await this.exec(['sh', '-c', `cd ${ROOT} && php application/commands/console.php install admin '${this.password}' Administrator admin@example.com`]);
    await this.installPlugin();
    await this.sql(`INSERT INTO lime_plugins (name, plugin_type, active, priority, version, load_error) VALUES ('AuthLDAPExtended', 'upload', 1, 0, '1.1.0', 0)`);
    await this.sql(`REPLACE INTO lime_settings_global (stg_name, stg_value) VALUES ('RPCInterface', 'json')`);
    await this.exec(['sh', '-c', 'cat > /tmp/password'], this.password);
    await this.look();
  }

  async stop() {
    await run('docker', ['rm', '-f', '-v', `${this.name}-web`, `${this.name}-db`]).catch(() => {});
    await run('docker', ['network', 'rm', this.name]).catch(() => {});
  }

  async installPlugin(folder = PLUGIN) {
    await this.exec(['sh', '-c', `rm -rf ${UPLOADED} && mkdir -p ${ROOT}/upload/plugins`]);
    await run('docker', ['cp', folder, `${this.name}-web:${UPLOADED}`]);
    await this.exec(['chown', '-R', 'root:root', UPLOADED]);
  }

  /** Runs SQL */
  sql(query) { return run('docker', ['exec', '-i', `${this.name}-db`, 'mariadb', '-uroot', '--default-character-set=utf8mb4', '-N', '-B', 'limesurvey'], query); }

  /** @returns {Promise<string[][]>} */
  async rows(query) {
    const text = await this.sql(query);
    return text === '' ? [] : text.replace(/\n$/, '').split('\n').map((line) => line.split('\t'));
  }

  static bytes(value) { return `UNHEX('${Buffer.from(String(value)).toString('hex')}')`; }

  static quote(value) { return `CONVERT(${Site.bytes(value)} USING utf8mb4)`; }

  /** Writes settings of the plugin, as LimeSurvey stores them. undefined deletes one */
  set(settings, plugin = this.pluginId) {
    return this.sql(Object.entries(settings).map(([key, value]) => `DELETE FROM lime_plugin_settings WHERE plugin_id = ${plugin} AND \`key\` = '${key}';`
      + (value === undefined ? '' : `INSERT INTO lime_plugin_settings (plugin_id, \`key\`, value) VALUES (${plugin}, '${key}', ${Site.quote(JSON.stringify(value))});`)).join('\n'));
  }

  async setting(key) {
    const [row] = await this.rows(`SELECT value FROM lime_plugin_settings WHERE plugin_id = ${this.pluginId} AND \`key\` = '${key}'`);
    return row ? JSON.parse(row[0].replace(/\\\\/g, '\\')) : undefined;
  }

  /** Changes the directory: "dn: ..." blocks of ldapmodify. It also takes an entry to add */
  ldap(changes) {
    return this.exec(['ldapmodify', '-c', '-a', '-x', '-H', 'ldap://localhost', '-D', 'cn=admin,dc=example,dc=com', '-w', this.password], changes);
  }

  /** Replaces attributes of a person. An empty array deletes one */
  person(uid, attributes) {
    return this.ldap(`dn: uid=${uid},${PEOPLE}\nchangetype: modify\n` + Object.entries(attributes).map(([name, values]) => `replace: ${name}\n${[values].flat().map((v) => `${name}:: ${Buffer.from(v).toString('base64')}\n`).join('')}-\n`).join(''));
  }

  /** Adds a person */
  add(uid, attributes = {}, parent = PEOPLE) {
    const values = { objectClass: 'inetOrgPerson', uid, cn: `Name of ${uid}`, sn: 'Person', mail: `person${Buffer.from(uid).toString('hex')}@example.com`, userPassword: this.password, ...attributes };
    const dn = `uid=${uid.replace(/([<>,+"\\;=#])/g, '\\$1')},${parent}`;
    return this.ldap(`dn:: ${Buffer.from(dn).toString('base64')}\nchangetype: add\n` + Object.entries(values).flatMap(([name, value]) => [value].flat().map((v) => `${name}:: ${Buffer.from(v).toString('base64')}\n`)).join(''));
  }

  /** Users, settings and directory as at the beginning */
  async reset() {
    const seed = readFileSync(join(HERE, 'site', 'seed.ldif'), 'utf8').replaceAll('@PASSWORD@', this.password)
      .replace(/^(dn|cn): (.*[^\x00-\x7F].*)$/gm, (_, name, value) => `${name}:: ${Buffer.from(value).toString('base64')}`);
    const auth = `-x -H ldap://localhost -D cn=admin,dc=example,dc=com -w '${this.password}'`;
    await Promise.all([
      this.exec(['sh', '-c', `for ou in people staff groups; do ldapdelete -r ${auth} ou=$ou,dc=example,dc=com 2>/dev/null; done; ldapadd ${auth} >/dev/null; rm -f ${ROOT}/tmp/runtime/plugin.log ${UPLOADED}/auth_ldap_hooks.php ${ROOT}/application/config/auth_ldap_hooks.php`], seed),
      this.sql(`DELETE FROM lime_users WHERE uid > ${this.lastUid};
        UPDATE lime_users SET email = 'admin@example.com', full_name = 'Administrator' WHERE uid = 1;
        DELETE FROM lime_permissions WHERE entity = 'role' OR uid > ${this.lastUid};
        DELETE FROM lime_user_groups; DELETE FROM lime_user_in_groups; DELETE FROM lime_permissiontemplates; DELETE FROM lime_user_in_permissionrole;
        DELETE FROM lime_failed_login_attempts;
        DELETE FROM lime_plugin_settings WHERE plugin_id = ${this.pluginId};
        DELETE FROM lime_plugin_settings WHERE plugin_id = (SELECT id FROM lime_plugins WHERE name = 'AuthLDAP');
        UPDATE lime_plugins SET active = 0 WHERE name IN ('AuthLDAP', 'TwoFactorAdminLogin');
        UPDATE lime_plugins SET active = 1, priority = 0, load_error = 0, load_error_message = NULL WHERE id = ${this.pluginId};
        DROP TABLE IF EXISTS lime_user_mfa_settings, lime_twoFactorUsers;`),
    ]);
    await this.set({
      server: 'ldap://localhost', ldapmode: 'searchandbind', searchuserattribute: 'uid', usersearchbase: PEOPLE,
      mailattribute: 'mail', fullnameattribute: 'cn', autocreate: '1', audit: '1',
    });
  }

  /** @returns {Promise<{uid: number, user: string, name: string, email: string}[]>} The users that the tests have created */
  async users() {
    return (await this.rows(`SELECT uid, users_name, full_name, COALESCE(email, '') FROM lime_users WHERE uid > ${this.lastUid} ORDER BY uid`)).map(([uid, user, name, email]) => ({ uid: Number(uid), user, name, email }));
  }

  async user(name) { return (await this.users()).find((u) => u.user === name); }

  /** Adds a user of LimeSurvey, as an administrator would. By default, one that can log in with LDAP */
  async addUser(name, { email = `${name}@local.example.com`, fullName = `Local ${name}`, permissions = ['auth_ldap'], active = 1 } = {}) {
    await this.sql(`INSERT INTO lime_users (users_name, password, full_name, parent_id, lang, email, created${this.hasStatus ? ', user_status' : ''}) VALUES (${Site.quote(name)}, 'x', ${Site.quote(fullName)}, 1, 'auto', ${Site.quote(email)}, NOW()${this.hasStatus ? `, ${active}` : ''});
      SET @uid = LAST_INSERT_ID();` + permissions.map((p) => `INSERT INTO lime_permissions (entity, entity_id, uid, permission, create_p, read_p, update_p, delete_p, import_p, export_p) VALUES ('global', 0, @uid, '${p}', 0, 1, 0, 0, 0, 0);`).join(''));
    return (await this.users()).at(-1).uid;
  }

  async addRole(name, permissions = ['auth_ldap']) {
    await this.sql(`INSERT INTO lime_permissiontemplates (name, description, renewed_last, created_at, created_by) VALUES (${Site.quote(name)}, 'x', NOW(), NOW(), 1); SET @id = LAST_INSERT_ID();`
      + permissions.map((p) => `INSERT INTO lime_permissions (entity, entity_id, uid, permission, create_p, read_p, update_p, delete_p, import_p, export_p) VALUES ('role', @id, 0, '${p}', 1, 1, 0, 0, 0, 0);`).join(''));
    return Number((await this.rows('SELECT MAX(ptid) FROM lime_permissiontemplates'))[0][0]);
  }

  async addGroup(name, owner = 1) {
    await this.sql(`INSERT INTO lime_user_groups (name, description, owner_id) VALUES (${Site.quote(name)}, 'x', ${owner})`);
    return Number((await this.rows('SELECT MAX(ugid) FROM lime_user_groups'))[0][0]);
  }

  /** Names of the groups of a user, in order */
  async groupsOf(name) {
    return (await this.rows(`SELECT g.name FROM lime_user_groups g JOIN lime_user_in_groups m ON m.ugid = g.ugid JOIN lime_users u ON u.uid = m.uid WHERE BINARY u.users_name = ${Site.bytes(name)} ORDER BY g.name`)).map((r) => r[0]).join(',');
  }

  async rolesOf(name) {
    return (await this.rows(`SELECT r.name FROM lime_permissiontemplates r JOIN lime_user_in_permissionrole m ON m.ptid = r.ptid JOIN lime_users u ON u.uid = m.uid WHERE BINARY u.users_name = ${Site.bytes(name)} ORDER BY r.name`)).map((r) => r[0]).join(',');
  }

  log() { return this.exec(['sh', '-c', `cat ${ROOT}/tmp/runtime/plugin.log 2>/dev/null; true`]); }

  /** Writes the hooks of the site, with some functions changed: {name: 'body'} */
  async hooks(bodies, folder = `${ROOT}/application/config`) {
    let code = readFileSync(join(PLUGIN, 'auth_ldap_hooks.dist.php'), 'utf8');
    for (const [name, body] of Object.entries(bodies)) {
      code = code.replace(new RegExp(`(function auth_ldap_hook_${name}\\([^{]*\\{)[\\s\\S]*?\\n\\}`), (_, head) => `${head}\n${body}\n}`);
    }
    await this.exec(['sh', '-c', `cat > ${folder === 'plugin' ? UPLOADED : folder}/auth_ldap_hooks.php`], code);
  }

  async activate(name, priority = 0) {
    await this.sql(`UPDATE lime_plugins SET active = 1, priority = ${priority} WHERE name = '${name}'`);
    return Number((await this.rows(`SELECT id FROM lime_plugins WHERE name = '${name}'`))[0][0]);
  }

  /** Calls the API (RemoteControl) */
  async api(method, ...params) {
    const response = await fetch(`${this.url}/index.php/admin/remotecontrol`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ method, params, id: 1 }) });
    const text = await response.text();
    try { return JSON.parse(text).result; } catch { return `HTTP ${response.status} ${text.slice(0, 200)}`; }
  }
}

/** The register of test runs of the laptop, if there is one */
export async function register(options) {
  const module = join(homedir(), '.test-runs', 'test-runs.mjs');
  return existsSync(module) ? (await import(module)).start(options) : null;
}
