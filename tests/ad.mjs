import { randomBytes } from 'node:crypto';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { run, Visitor } from './site.mjs';

// The plugin with an Active Directory domain: example.com (EXAMPLE), whose controller is dc1.example.com. It is made
// with Samba, which has the schema, the login names, the states of the accounts and the errors of Active Directory

const HERE = dirname(fileURLToPath(import.meta.url));
const NAME = 'ldapextended-test-ad';
const ROOT = 'DC=example,DC=com';
const STAFF = `OU=Staff,${ROOT}`;
const GROUPS = `OU=Groups,${ROOT}`;
const base64 = (text, encoding = 'utf8') => Buffer.from(text, encoding).toString('base64');

export class Domain {
  constructor() { this.password = `Aa1-${randomBytes(12).toString('hex')}`; }

  exec(args, input = '') { return run('docker', ['exec', '-i', '-e', 'LDAPTLS_CACERT=/tmp/dc.crt', NAME, ...args], input); }

  async start() {
    await this.stop();
    await run('docker', ['build', '-q', '-t', NAME, join(HERE, 'ad')]);
    await run('docker', ['run', '-d', '--name', NAME, '--hostname', 'dc1.example.com', NAME, 'sh', '/start.sh', this.password]);
    for (let i = 0; ; i++) {
      if (await this.exec(['ldapwhoami', '-x', '-H', 'ldaps://dc1.example.com', '-D', 'administrator@example.com', '-w', this.password]).then(() => true, () => false)) break;
      if (i > 60) throw new Error(`the domain did not start: ${await run('docker', ['logs', '--tail', '5', NAME])}`);
      await new Promise((resolve) => setTimeout(resolve, 500));
    }
    await this.exec(['ldapadd', '-x', '-H', 'ldaps://dc1.example.com', '-D', 'administrator@example.com', '-w', this.password], this.entries());
    await this.exec(['samba-tool', 'domain', 'passwordsettings', 'set', '--account-lockout-threshold=5']);
    for (let i = 0; i < 5; i++) await this.exec(['ldapwhoami', '-x', '-H', 'ldaps://dc1.example.com', '-D', 'locked@example.com', '-w', 'wrong']).catch(() => {});
    this.certificate = await this.exec(['cat', '/tmp/dc.crt']);
  }

  /** Units, users and groups, as LDIF */
  entries() {
    const block = (dn, attributes) => `dn:: ${base64(dn)}\nchangetype: add\n${Object.entries(attributes).flatMap(([name, values]) => [values].flat().map((v) => (name === 'unicodePwd' ? `${name}:: ${base64(`"${v}"`, 'utf16le')}` : `${name}:: ${base64(String(v))}`))).join('\n')}\n`;
    const user = (cn, name, attributes = {}, unit = STAFF) => block(`CN=${cn.replace(',', '\\,')},${unit}`, {
      objectClass: 'user', sAMAccountName: name, userPrincipalName: `${name}@example.com`, displayName: cn, mail: `${name}@example.com`, unicodePwd: this.password, userAccountControl: 512, ...attributes,
    });
    const group = (cn, member, name = cn) => block(`CN=${cn.replace(',', '\\,')},${GROUPS}`, { objectClass: 'group', sAMAccountName: name.replace(',', ''), member });
    return [
      ...['Staff', 'Groups', 'Services', 'Other'].map((ou) => block(`OU=${ou},${ROOT}`, { objectClass: 'organizationalUnit' })),
      user('Survey search', 'limesurvey', {}, `OU=Services,${ROOT}`),
      user('Jane Doe', 'jane', { employeeType: 'Editors' }),
      user('Bob Roe', 'bob'),
      user('Núñez, José', 'jnunez', { displayName: 'José Núñez' }),
      user('Off', 'off', { userAccountControl: 514 }),
      user('Expired', 'expired', { accountExpires: '132223104000000000' }),
      user('Change', 'change', { pwdLastSet: 0 }),
      user('Locked', 'locked'),
      block(`CN=No Mail,${STAFF}`, { objectClass: 'user', sAMAccountName: 'nomail', userPrincipalName: 'nomail@example.com', unicodePwd: this.password, userAccountControl: 512 }),
      user('Out Side', 'outside', {}, `OU=Other,${ROOT}`),
      group('Sales', `CN=Jane Doe,${STAFF}`),
      group('Support', `CN=Bob Roe,${STAFF}`),
      group('Sales, EU', `CN=Núñez\\, José,${STAFF}`),
      group('Diseño', `CN=Núñez\\, José,${STAFF}`, 'Diseno'),
      // Bob is in it only through Support
      group('limesurvey', [`CN=Jane Doe,${STAFF}`, `CN=Núñez\\, José,${STAFF}`, `CN=Support,${GROUPS}`], 'ls-users'),
    ].join('\n');
  }

  /** The site finds the domain by its name, and trusts its certificate */
  async join(site) {
    await run('docker', ['network', 'connect', '--alias', 'dc1.example.com', '--alias', 'example.com', site.name, NAME]);
    await site.exec(['sh', '-c', 'cat >> /tmp/ldap.crt'], this.certificate);
    site.domain = this;
  }

  async stop() { await run('docker', ['rm', '-f', '-v', NAME]).catch(() => {}); }
}

const WRONG = /Incorrect (or expired )?username and\/or password/;
const NOT_USABLE = /Your password is correct, but your account cannot be used/;
const NOT_AVAILABLE = /login service is not available/;
const login = (site, name, password = site.domain.password) => new Visitor(site).login(name, password);
const seen = ({ in: isIn, error }) => (isIn ? 'in' : error);
const data = async (site) => (await site.users()).map(({ user, name, email }) => [user, name, email]);
const JANE = ['jane', 'Jane Doe', 'jane@example.com'];
/** The ones of the guide */
const settings = (site, changes = {}) => site.set({
  server: 'ldaps://dc1.example.com', ldapport: '', ldapversion: '3', ldapoptreferrals: '', ldaptls: '', ldapmode: 'searchandbind',
  searchuserattribute: 'sAMAccountName', usersearchbase: STAFF, binddn: 'limesurvey@example.com', bindpwd: site.domain.password,
  mailattribute: 'mail', fullnameattribute: 'displayName', autocreate: '1', audit: '1', ...changes,
});
const FROM_GROUPS = { groupattribute: 'memberOf', auto_create_group: '1', names_from_dn: '1' };

export const tests = [
  ['search: the settings of the guide', async (site, t) => {
    await settings(site);
    t.equal(seen(await login(site, 'jane')), 'in', 'first login');
    t.equal(await data(site), [JANE], 'users');
    t.equal(seen(await login(site, 'JANE')), 'in', 'second login, with capitals');
    t.equal((await site.users()).length, 1, 'number of users');
    t.equal(seen(await login(site, 'jnunez')), 'in', 'a DN with a comma and accents');
    t.equal((await data(site))[1], ['jnunez', 'José Núñez', 'jnunez@example.com'], 'their data');
  }],
  ['search: the settings page can save them', async (site, t) => {
    await settings(site);
    const visitor = new Visitor(site);
    await visitor.login('admin', site.password, { method: 'Authdb' });
    const url = `admin/pluginmanager/sa/configure?id=${site.pluginId}`;
    const page = await visitor.request(url);
    const form = Visitor.form(page, 'binddn');
    t.equal(Object.fromEntries(form).binddn, 'limesurvey@example.com', 'search account in the page');
    t.ok(!page.html.includes(site.domain.password), 'the password is not in the page');
  }],
  ['search: wrong password, unknown user and one of another unit read the same', async (site, t) => {
    await settings(site);
    const answers = [await login(site, 'jane', 'wrong'), await login(site, 'nobody'), await login(site, 'outside'), await login(site, 'jane', '')];
    for (const answer of answers) t.match(seen(answer), WRONG, 'message');
    t.equal(new Set(answers.map((a) => a.error)).size, 1, 'number of messages');
    t.equal(await site.users(), [], 'users');
  }],
  ['search: accounts that are disabled, expired, locked or must change the password', async (site, t) => {
    await settings(site);
    for (const [name, code, reason] of [['off', '533', 'the account is disabled'], ['expired', '701', 'the account has expired'], ['change', '773', 'the user must change the password'], ['locked', '775', 'the account is locked']]) {
      t.match(seen(await login(site, name)), WRONG, name);
      const line = (await site.log()).split('\n').filter((l) => l.includes(`"${name}"`)).join('\n');
      t.match(line, new RegExp(`\\(49\\), ${reason}\\. Details: .*data ${code}`), `${name}: reason in the log`);
    }
    t.equal(await site.users(), [], 'users');
  }],
  ['search: an extra filter without the disabled accounts', async (site, t) => {
    await settings(site, { extrauserfilter: '(!(userAccountControl:1.2.840.113556.1.4.803:=2))' });
    t.equal(seen(await login(site, 'jane')), 'in', 'jane');
    t.match(seen(await login(site, 'off')), WRONG, 'the disabled one');
    t.match(await site.log(), /no entry found/, 'log');
  }],
  ['search: by the user principal name and by the email', async (site, t) => {
    for (const attribute of ['userPrincipalName', 'mail']) {
      await settings(site, { searchuserattribute: attribute });
      t.equal(seen(await login(site, 'jane@example.com')), 'in', attribute);
    }
    t.equal(await data(site), [['jane@example.com', 'Jane Doe', 'jane@example.com']], 'users');
  }],
  ['search: the search account as a DN, as EXAMPLE\\name, wrong, and without it', async (site, t) => {
    for (const binddn of [`CN=Survey search,OU=Services,${ROOT}`, 'EXAMPLE\\limesurvey']) {
      await settings(site, { binddn });
      t.equal(seen(await login(site, 'jane')), 'in', binddn);
    }
    await settings(site, { bindpwd: 'wrong' });
    t.match(seen(await login(site, 'jane')), NOT_AVAILABLE, 'wrong password');
    t.match(await site.log(), /search account could not connect/, 'log with the wrong password');
    await settings(site, { binddn: '', bindpwd: '' });
    t.match(seen(await login(site, 'jane')), NOT_AVAILABLE, 'without account');
    t.match(await site.log(), /search failed/i, 'log without account');
  }],
  ['search: the whole domain as the base, without and with referrals', async (site, t) => {
    await settings(site, { usersearchbase: ROOT });
    t.equal(seen(await login(site, 'jane')), 'in', 'referrals off');
    // The other parts of the domain do not accept a search without an account: the settings page says to turn it off
    await site.set({ ldapoptreferrals: '1' });
    t.match(seen(await login(site, 'jane')), NOT_AVAILABLE, 'referrals on');
    t.match(await site.log(), /LDAP search failed in "DC=example,DC=com"/, 'log');
  }],
  ['connection: without encryption it is refused, and with Start-TLS it works', async (site, t) => {
    await settings(site, { server: 'ldap://dc1.example.com' });
    t.match(seen(await login(site, 'jane')), NOT_AVAILABLE, 'without encryption');
    t.match(await site.log(), /\(8\)\. Details: .*encryption required/, 'log');
    await site.set({ ldaptls: '1' });
    t.equal(seen(await login(site, 'jane')), 'in', 'Start-TLS');
  }],
  ['connection: the global catalog', async (site, t) => {
    await settings(site, { ldapport: '3269', usersearchbase: ROOT, ...FROM_GROUPS });
    t.equal(seen(await login(site, 'jane')), 'in', 'login');
    t.equal(await data(site), [JANE], 'users');
  }],
  ['simple bind: EXAMPLE\\name and name@example.com', async (site, t) => {
    for (const [userprefix, domainsuffix, name] of [['EXAMPLE\\', '', 'jane'], ['', '@example.com', 'jnunez']]) {
      await settings(site, { ldapmode: 'simplebind', userprefix, domainsuffix, binddn: '', bindpwd: '', ...FROM_GROUPS });
      t.equal(seen(await login(site, name)), 'in', name);
      t.equal((await site.user(name)).email, `${name}@example.com`, `email of ${name}`);
      t.match(seen(await login(site, name, 'wrong')), WRONG, `${name}: wrong password`);
    }
    t.equal(await site.groupsOf('jane'), 'limesurvey,Sales', 'groups');
    t.match(seen(await login(site, 'off')), WRONG, 'disabled account');
    t.match(seen(await login(site, 'outside')), /no valid email address/, 'one of another unit, whose entry is not read');
  }],
  ['groups: from memberOf, with commas and accents in the names', async (site, t) => {
    await settings(site, FROM_GROUPS);
    for (const [name, groups] of [['jane', 'limesurvey,Sales'], ['bob', 'Support'], ['jnunez', 'Diseño,limesurvey,Sales, EU']]) {
      t.equal(seen(await login(site, name)), 'in', name);
      t.equal(await site.groupsOf(name), groups, `groups of ${name}`);
    }
  }],
  ['groups: the ones that are not in memberOf are removed if the setting says so', async (site, t) => {
    await settings(site, { ...FROM_GROUPS, sync_group: '1' });
    const uid = await site.addUser('jane');
    const old = await site.addGroup('Old');
    await site.sql(`INSERT INTO lime_user_in_groups (ugid, uid) VALUES (${old}, ${uid})`);
    t.equal(seen(await login(site, 'jane')), 'in', 'login');
    t.equal(await site.groupsOf('jane'), 'limesurvey,Sales', 'groups');
  }],
  ['roles: from memberOf', async (site, t) => {
    await settings(site, { roleattribute: 'memberOf', names_from_dn: '1' });
    await site.addRole('Sales');
    t.equal(seen(await login(site, 'jane')), 'in', 'login');
    t.equal(await site.rolesOf('jane'), 'Sales', 'roles');
    t.equal(seen(await login(site, 'jane')), 'in', 'second login');
  }],
  ['restriction: direct members, nested members, and a DN with a comma', async (site, t) => {
    await settings(site, { groupsearchbase: GROUPS, groupsearchfilter: '(&(cn=limesurvey)(member=$userdn))' });
    t.equal(seen(await login(site, 'jane')), 'in', 'direct member');
    t.equal(seen(await login(site, 'jnunez')), 'in', 'direct member with a comma in the DN');
    t.match(seen(await login(site, 'bob')), NOT_USABLE, 'member of a member');
    await site.set({ groupsearchfilter: '(&(cn=limesurvey)(member:1.2.840.113556.1.4.1941:=$userdn))' });
    t.equal(seen(await login(site, 'bob')), 'in', 'member of a member, with the rule of Active Directory');
    await site.set({ groupsearchbase: STAFF, groupsearchfilter: `(&(sAMAccountName=$username)(memberOf=CN=Support,${GROUPS}))` });
    t.equal(seen(await login(site, 'bob')), 'in', 'filter with memberOf');
    t.match(seen(await login(site, 'jane')), NOT_USABLE, 'filter with memberOf, not a member');
  }],
  ['user data: without email there is no user', async (site, t) => {
    await settings(site);
    t.match(seen(await login(site, 'nomail')), /no valid email address/, 'message');
    t.equal(await site.users(), [], 'users');
  }],
  ['user data: read as the user', async (site, t) => {
    await settings(site, { readattributesasuser: '1', ...FROM_GROUPS });
    t.equal(seen(await login(site, 'jnunez')), 'in', 'login');
    t.equal(await data(site), [['jnunez', 'José Núñez', 'jnunez@example.com']], 'users');
    t.equal(await site.groupsOf('jnunez'), 'Diseño,limesurvey,Sales, EU', 'groups');
  }, (site) => site.asksSecondFactor],
  ['user management: adds a user of the domain', async (site, t) => {
    await settings(site, FROM_GROUPS);
    const visitor = new Visitor(site);
    await visitor.login('admin', site.password, { method: 'Authdb' });
    const add = async (name) => {
      const list = await visitor.request('userManagement/index');
      return (await visitor.post('userManagement/applyEdit', { YII_CSRF_TOKEN: Visitor.token(list), 'User[uid]': '', 'User[users_name]': name, 'User[email]': '', 'User[full_name]': '', 'login_methods[]': 'auth_ldap' })).html;
    };
    t.match(await add('jnunez'), /"success":\s*true/, 'jnunez');
    t.equal(await data(site), [['jnunez', 'José Núñez', 'jnunez@example.com']], 'user');
    t.equal(await site.groupsOf('jnunez'), 'Diseño,limesurvey,Sales, EU', 'groups');
    t.match(await add('nobody'), /not found in LDAP/, 'a user that is not in the domain');
  }, (site) => site.major === 7 && site.minor >= 9],
  ['API: gives a session key', async (site, t) => {
    await settings(site);
    const key = await site.api('get_session_key', 'jane', site.domain.password, 'AuthLDAPExtended');
    t.ok(typeof key === 'string' && /^[\w~-]{20,}$/.test(key), `key: ${JSON.stringify(key)}`);
    t.match(JSON.stringify(await site.api('get_session_key', 'off', site.domain.password, 'AuthLDAPExtended')), /Invalid user name or password/i, 'disabled account');
  }],
];
