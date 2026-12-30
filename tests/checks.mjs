import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { PEOPLE, totp, Visitor } from './site.mjs';

// The checks: [name, function, on which sites]. Each one starts with the users, settings and directory of site.reset()

const WRONG = /Incorrect (or expired )?username and\/or password/;
const NOT_USABLE = /Your password is correct, but your account cannot be used/;
const NOT_AVAILABLE = /login service is not available/;
const GROUPS = 'ou=groups,dc=example,dc=com';
const SIMPLE_BIND = { ldapmode: 'simplebind', userprefix: 'uid=', domainsuffix: `,${PEOPLE}`, usersearchbase: '', searchuserattribute: '' };

let builtZip;
const login = (site, ...args) => new Visitor(site).login(...args);
const isKey = (answer) => typeof answer === 'string' && /^[\w~-]{20,}$/.test(answer);
const seen = ({ in: isIn, error }) => (isIn ? 'in' : error);

export const tests = [
  // ---------------------------------------------------------------------------------------------------- Login
  ['login: creates the user and then uses it', async (site, t) => {
    const first = await login(site, 'jane');
    t.equal(seen(first), 'in', 'first login');
    t.equal((await site.users()).map(({ user, name, email }) => [user, name, email]), [['jane', 'Jane Doe', 'jane@example.com']], 'users');
    t.equal(seen(await login(site, 'jane')), 'in', 'second login');
    t.equal((await site.users()).length, 1, 'number of users after the second login');
  }],
  ['login: wrong password, unknown user and empty password read the same', async (site, t) => {
    await login(site, 'jane');
    const answers = [await login(site, 'jane', 'wrong'), await login(site, 'nobody'), await login(site, 'bob', 'wrong'), await login(site, 'jane', '')];
    for (const answer of answers) { t.ok(!answer.in, 'nobody gets in'); t.match(answer.error, WRONG, 'message'); }
    t.equal(new Set(answers.map((a) => a.error)).size, 1, 'number of different messages');
    t.equal((await site.users()).length, 1, 'users');
  }],
  ['login: capitals and spaces around the name do not make another user', async (site, t) => {
    for (const name of ['jane', 'JANE', ' jane', 'jane ', 'Jane']) t.equal(seen(await login(site, name)), 'in', `login as "${name}"`);
    t.equal((await site.users()).map((u) => u.user), ['jane'], 'users');
  }],
  ['login: with capitals the first time, the user has the name of LDAP', async (site, t) => {
    t.equal(seen(await login(site, 'JANE')), 'in', 'login');
    t.equal((await site.users()).map((u) => u.user), ['jane'], 'users');
  }],
  ['login: without automatic creation only the existing users get in', async (site, t) => {
    await site.set({ autocreate: '' });
    await site.addUser('Jane');
    t.equal(seen(await login(site, 'jane')), 'in', 'login of the existing user');
    t.match((await login(site, 'bob')).error, WRONG, 'login of an unknown user');
    t.equal((await site.users()).map((u) => u.user), ['Jane'], 'users');
  }],
  ['login: a user without the LDAP permission cannot get in, nor is changed', async (site, t) => {
    await site.set({ roleattribute: 'employeeType', auto_create_role: '1' });
    await site.addUser('jane', { permissions: [] });
    const answer = await login(site, 'jane');
    t.match(answer.error, WRONG, 'message');
    t.equal((await site.user('jane')).email, 'jane@local.example.com', 'email');
    t.equal(await site.rolesOf('jane'), '', 'roles');
    t.match(await site.log(), /do not have the permission "Use LDAP authentication"/, 'log');
  }],
  ['login: a deactivated user is not changed', async (site, t) => {
    await site.set({ groupattribute: 'departmentNumber', auto_create_group: '1' });
    await site.addUser('jane', { active: 0 });
    t.ok(!(await login(site, 'jane')).in, 'does not get in');
    t.equal((await site.user('jane')).email, 'jane@local.example.com', 'email');
    t.equal(await site.groupsOf('jane'), '', 'groups');
  }, (site) => site.hasStatus],
  ['login: the initial administrator needs the setting, and their data is not changed', async (site, t) => {
    t.match((await login(site, 'admin')).error, WRONG, 'setting off');
    await site.set({ allowInitialUser: '1', roleattribute: 'employeeType', auto_create_role: '1', sync_role: '1' });
    t.equal(seen(await login(site, 'admin')), 'in', 'setting on');
    t.equal(await site.rows('SELECT full_name, email FROM lime_users WHERE uid = 1'), [['Administrator', 'admin@example.com']], 'name and email');
    t.equal(await site.rolesOf('admin'), '', 'roles');
  }],
  ['login: the internal database still works', async (site, t) => {
    t.equal(seen(await login(site, 'admin', site.password, { method: 'Authdb' })), 'in', 'login of admin');
    t.ok(!(await login(site, 'jane', site.password, { method: 'Authdb' })).in, 'jane is not in the database');
  }],
  ['login: automatic users can create surveys only if the setting says so', async (site, t) => {
    await login(site, 'jane');
    await site.set({ automaticsurveycreation: '1' });
    await login(site, 'bob');
    t.equal(await site.rows(`SELECT u.users_name FROM lime_permissions p JOIN lime_users u ON u.uid = p.uid WHERE p.permission = 'surveys' AND p.create_p = 1 AND u.uid > ${site.lastUid}`), [['bob']], 'users that can create surveys');
  }],
  ['API: gives a session key only with the right password', async (site, t) => {
    const key = await site.api('get_session_key', 'jane', site.password, 'AuthLDAPExtended');
    t.ok(isKey(key), `session key: ${JSON.stringify(key)}`);
    t.match(JSON.stringify(await site.api('get_session_key', 'jane', 'wrong', 'AuthLDAPExtended')), /Invalid user name or password/i, 'wrong password');
  }],

  // ------------------------------------------------------------------------------------------------- Username
  ['username: LDAP filters in it are only text', async (site, t) => {
    await site.addUser('jane');
    for (const name of ['ja*', '*', '\\6aane', 'jane)(mail=j*', 'jane)(|(uid=*']) {
      t.match((await login(site, name)).error, WRONG, `login as ${name}`);
    }
    t.equal((await site.users()).length, 1, 'users');
  }],
  ['username: control characters and arrays are refused without errors', async (site, t) => {
    await site.addUser('jane');
    for (const [name, password] of [['jane\0', site.password], ['jane\nx', site.password], ['jane', `${site.password}\0`], ['jane', `${site.password}\0x`], ['\0', '\0'], ['', '']]) {
      const answer = await login(site, name, password);
      t.ok(!answer.in, `${JSON.stringify(name)} does not get in`);
      t.ok(answer.status < 500, `${JSON.stringify(name)}: ${answer.error}`);
    }
    const visitor = new Visitor(site);
    const form = await visitor.request('admin/authentication/sa/login');
    for (const fields of [{ 'user[]': 'jane', password: site.password }, { user: 'jane', 'password[]': site.password }]) {
      const page = await visitor.post('admin/authentication/sa/login', { YII_CSRF_TOKEN: Visitor.token(form), authMethod: 'AuthLDAPExtended', loginlang: 'default', action: 'login', login_submit: 'login', ...fields });
      t.ok(!page.html.includes('AuthLDAPExtended.php'), 'no path of the plugin in the page');
      t.ok(!(await visitor.isIn()), 'an array does not get in');
    }
  }],
  ['username: accents make another user', async (site, t) => {
    await site.add('jané');
    await site.addUser('jane', { email: 'first@example.com' });
    const answer = await login(site, 'jané');
    t.equal((await site.user('jane')).email, 'first@example.com', 'email of jane');
    t.ok(!answer.in || (await site.users()).some((u) => u.user === 'jané'), 'jané is not logged in as jane');
  }],
  ['username: the existing user is the one of the LDAP entry', async (site, t) => {
    // With mail as the username, the entry may have several
    await site.person('jane', { mail: ['jane@example.com', 'doe@example.com'] });
    await site.set({ searchuserattribute: 'mail' });
    t.equal(seen(await login(site, 'doe@example.com')), 'in', 'login');
    t.equal((await site.users()).map((u) => u.user), ['doe@example.com'], 'users');
  }],
  ['username: with HTML is not created', async (site, t) => {
    await site.add('<b>x</b>');
    const answer = await login(site, '<b>x</b>');
    t.match(answer.error, NOT_USABLE, 'message');
    t.equal(await site.users(), [], 'users');
  }],
  ['username: longer than the column is not created', async (site, t) => {
    await site.add('x'.repeat(65));
    t.match((await login(site, 'x'.repeat(65))).error, NOT_USABLE, 'message');
    t.equal(await site.users(), [], 'users');
  }],
  ['username: a new line does not make lines in the log', async (site, t) => {
    await login(site, 'x\r\n2026/01/01 "admin" logged in');
    const log = await site.log();
    t.match(log, /Login of "x 2026/, 'log');
    t.noMatch(log, /^2026\/01\/01 "admin"/m, 'log');
  }],

  // -------------------------------------------------------------------------------------------- Search and bind
  ['search: the first base that has the user is used', async (site, t) => {
    await site.add('jane', { mail: 'other-jane@example.com', userPassword: 'another' }, 'ou=staff,dc=example,dc=com');
    await site.set({ usersearchbase: `ou=staff,dc=example,dc=com; ${PEOPLE};` });
    t.match((await login(site, 'jane')).error, WRONG, 'password of the second base');
    t.equal(seen(await login(site, 'bob')), 'in', 'user that is only in the second base');
    t.equal(seen(await login(site, 'jane', 'another')), 'in', 'password of the first base');
    t.equal((await site.user('jane')).email, 'other-jane@example.com', 'email');
  }],
  ['search: a base that does not exist does not hide the others', async (site, t) => {
    await site.set({ usersearchbase: `ou=wrong,dc=example,dc=com;${PEOPLE}` });
    t.equal(seen(await login(site, 'jane')), 'in', 'login');
    await site.set({ usersearchbase: 'ou=wrong,dc=example,dc=com' });
    t.match((await login(site, 'jane')).error, NOT_AVAILABLE, 'only the wrong one');
    t.match(await site.log(), /LDAP search failed in "ou=wrong/, 'log');
  }],
  ['search: two entries with the same name are refused', async (site, t) => {
    await site.add('jane', { mail: 'other-jane@example.com' }, 'ou=staff,dc=example,dc=com');
    await site.set({ usersearchbase: 'dc=example,dc=com' });
    t.match((await login(site, 'jane')).error, WRONG, 'message');
    t.match(await site.log(), /2 entries found/, 'log');
  }],
  ['search: the extra filter is applied', async (site, t) => {
    await site.set({ extrauserfilter: '(employeeType=Editors)' });
    t.equal(seen(await login(site, 'jane')), 'in', 'jane matches');
    t.match((await login(site, 'bob')).error, WRONG, 'bob does not');
    await site.set({ extrauserfilter: '(employeeType=Editors' });
    const answer = await login(site, 'jane');
    t.match(answer.error, NOT_AVAILABLE, 'filter without its last parenthesis');
  }],
  ['search: the search account', async (site, t) => {
    await site.set({ binddn: `uid=bob,${PEOPLE}`, bindpwd: site.password });
    t.equal(seen(await login(site, 'jane')), 'in', 'right password, stored without encryption by an earlier version');
    await site.set({ bindpwd: 'wrong' });
    t.match((await login(site, 'jane')).error, NOT_AVAILABLE, 'wrong password');
    t.match(await site.log(), /the search account could not connect to .*Invalid credentials \(49\)/, 'log');
  }],
  ['search: without the settings it needs', async (site, t) => {
    await site.set({ usersearchbase: '' });
    t.match((await login(site, 'jane')).error, NOT_AVAILABLE, 'message');
    t.match(await site.log(), /base DN of the users is empty/, 'log');
  }],
  ['search: the group restriction', async (site, t) => {
    for (const filter of ['(&(cn=limesurvey)(member=$userdn))', '(&(cn=lsusers)(memberUid=$username))']) {
      await site.set({ groupsearchbase: GROUPS, groupsearchfilter: filter });
      t.equal(seen(await login(site, 'JANE')), 'in', `jane is a member with ${filter}`);
      t.match((await login(site, 'bob')).error, NOT_USABLE, `bob is not with ${filter}`);
      t.match((await login(site, 'bob', 'wrong')).error, WRONG, `bob with a wrong password and ${filter}`);
    }
    t.equal((await site.users()).map((u) => u.user), ['jane'], 'users');
    await site.set({ groupsearchfilter: '(&(cn=lsusers)(memberUid=$username)' });
    t.match((await login(site, 'jane')).error, NOT_AVAILABLE, 'filter with an error');
  }],
  ['search: the attributes can be read as the user', async (site, t) => {
    t.match((await login(site, 'shy')).error, /Reason: your LDAP entry has no valid email address/, 'the search account cannot read the email');
    await site.set({ readattributesasuser: '1' });
    t.equal(seen(await login(site, 'shy')), 'in', 'login');
    t.equal((await site.user('shy'))?.email, 'shy@example.com', 'email');
  }],

  // ----------------------------------------------------------------------------------------------- Connection
  ['connection: server down', async (site, t) => {
    await site.set({ server: 'ldap://localhost', ldapport: '3999' });
    t.match((await login(site, 'jane')).error, NOT_AVAILABLE, 'search and bind');
    await site.set(SIMPLE_BIND);
    t.match((await login(site, 'jane')).error, NOT_AVAILABLE, 'simple bind');
    t.match(await site.log(), /Can't contact LDAP server \(-1\)/, 'log');
  }],
  ['connection: LDAPv3 is used unless version 2 is chosen', async (site, t) => {
    await site.set({ ldapversion: undefined });
    t.equal(seen(await login(site, 'jane')), 'in', 'nothing chosen');
    await site.set({ ldapversion: '2' });
    t.match((await login(site, 'jane')).error, NOT_AVAILABLE, 'version 2, which the server refuses');
  }],
  ['connection: Start-TLS and ldaps', async (site, t) => {
    await site.set({ ldapversion: '3', ldaptls: '1' });
    t.equal(seen(await login(site, 'jane')), 'in', 'Start-TLS');
    await site.set({ server: 'ldaps://localhost', ldapport: '636' });
    t.equal(seen(await login(site, 'jane')), 'in', 'ldaps, with Start-TLS still ticked');
    await site.set({ ldapport: '' });
    t.equal(seen(await login(site, 'jane')), 'in', 'ldaps without a port');
    await site.set({ server: 'ldap://localhost', ldapport: '3890' });
    const answer = await login(site, 'jane');
    t.match(answer.error, NOT_AVAILABLE, 'server without TLS');
    t.match(await site.log(), /Start-TLS failed/, 'log');
  }],

  // ---------------------------------------------------------------------------------------------- Simple bind
  ['simple bind: with a DN, and nothing about the search', async (site, t) => {
    await site.set({ ...SIMPLE_BIND, groupattribute: 'departmentNumber', auto_create_group: '1' });
    t.equal(seen(await login(site, 'JANE')), 'in', 'first login');
    t.equal((await site.users()).map(({ user, name, email }) => [user, name, email]), [['jane', 'Jane Doe', 'jane@example.com']], 'users');
    t.equal(await site.groupsOf('jane'), 'Research,Sales', 'groups');
    t.equal(seen(await login(site, 'jane')), 'in', 'second login');
    t.match((await login(site, 'jane', 'wrong')).error, WRONG, 'wrong password');
  }],
  ['simple bind: the username cannot change the DN', async (site, t) => {
    await site.set({ ...SIMPLE_BIND, domainsuffix: ',dc=example,dc=com' });
    t.match((await login(site, 'jane,ou=people')).error, WRONG, 'message');
    t.equal(await site.users(), [], 'users');
  }],
  ['simple bind: the group restriction and the extra filter are applied', async (site, t) => {
    await site.set({ ...SIMPLE_BIND, groupsearchbase: GROUPS, groupsearchfilter: '(&(cn=limesurvey)(member=$userdn))' });
    t.equal(seen(await login(site, 'jane')), 'in', 'jane is in the group');
    t.match((await login(site, 'bob')).error, NOT_USABLE, 'bob is not');
    await site.set({ groupsearchbase: '', groupsearchfilter: '', extrauserfilter: '(employeeType=Editors)' });
    t.equal(seen(await login(site, 'jane')), 'in', 'jane matches the filter');
    t.match((await login(site, 'bob')).error, NOT_USABLE, 'bob does not');
  }],
  ['simple bind: login names of Active Directory', async (site, t) => {
    await (await settingsPage(site)).save({ ldapmode: 'simplebind' });
    await (await settingsPage(site)).save({ userprefix: 'EXAMPLE\\' });
    t.equal(await site.setting('userprefix'), 'EXAMPLE\\', 'prefix saved in the settings page');
    for (const [userprefix, domainsuffix, user] of [['EXAMPLE\\', '', 'jane'], ['', '@example.com', 'bob']]) {
      await site.set({ ldapmode: 'simplebind', ldapport: '3891', userprefix, domainsuffix, searchuserattribute: '', usersearchbase: '' });
      t.match((await login(site, user)).error, /no valid email address/, `${user}: without the search the email is not known`);
      await site.addUser(user, { email: `${user}-local@example.com` });
      t.equal(seen(await login(site, user)), 'in', `${user}: an existing user`);
      t.equal((await site.user(user)).email, `${user}-local@example.com`, `${user}: email without the search`);
      await site.set({ groupsearchbase: GROUPS, groupsearchfilter: '(member=$userdn)' });
      t.match((await login(site, user)).error, NOT_AVAILABLE, `${user}: restriction that needs the DN`);
      await site.set({ searchuserattribute: 'uid', usersearchbase: PEOPLE, groupsearchbase: '', groupsearchfilter: '' });
      t.equal(seen(await login(site, user)), 'in', `${user}: with the search`);
      t.equal((await site.user(user)).email, `${user}@example.com`, `${user}: email with the search`);
    }
  }],

  // ------------------------------------------------------------------------------------------------ User data
  ['user data: name and email are updated, and an empty value is not copied', async (site, t) => {
    await login(site, 'jane');
    await site.person('jane', { mail: 'new@example.com', cn: 'Jane <b>New</b> Name' });
    await login(site, 'jane');
    let { name, email } = await site.user('jane');
    t.equal([name, email], ['Jane New Name', 'new@example.com'], 'new values');
    await site.person('jane', { mail: [] });
    await login(site, 'jane');
    ({ name, email } = await site.user('jane'));
    t.equal([name, email], ['Jane New Name', 'new@example.com'], 'without mail in LDAP');
    await site.person('jane', { mail: 'not an address' });
    t.equal(seen(await login(site, 'jane')), 'in', 'login with a wrong address in LDAP');
    t.equal((await site.user('jane')).email, 'new@example.com', 'email with a wrong address in LDAP');
  }],
  ['user data: the update can be turned off', async (site, t) => {
    await login(site, 'jane');
    await site.set({ auto_update_users: '' });
    await site.person('jane', { mail: 'new@example.com' });
    await login(site, 'jane');
    t.equal((await site.user('jane')).email, 'jane@example.com', 'email');
  }],
  ['user data: without the name of the attributes nothing is updated', async (site, t) => {
    await site.set({ mailattribute: '', fullnameattribute: '' });
    await site.addUser('jane');
    t.equal(seen(await login(site, 'jane')), 'in', 'login');
    const { name, email } = await site.user('jane');
    t.equal([name, email], ['Local jane', 'jane@local.example.com'], 'name and email');
  }],
  ['user data: without email there is no user', async (site, t) => {
    const answer = await login(site, 'nomail');
    t.match(answer.error, /Your password is correct.*no valid email address/, 'message');
    t.equal(await site.users(), [], 'users');
  }],
  ['user data: a long name is cut', async (site, t) => {
    await site.person('jane', { cn: 'ñ'.repeat(60) });
    t.equal(seen(await login(site, 'jane')), 'in', 'creation');
    t.equal((await site.user('jane')).name, 'ñ'.repeat(50), 'name when created');
    await site.person('jane', { cn: 'á'.repeat(60) });
    t.equal(seen(await login(site, 'jane')), 'in', 'update');
    t.equal((await site.user('jane')).name, 'á'.repeat(50), 'name when updated');
  }],
  ['user data: the email of another user does not stop the login', async (site, t) => {
    await login(site, 'jane');
    await login(site, 'bob');
    await site.person('bob', { mail: 'jane@example.com' });
    t.equal(seen(await login(site, 'bob')), 'in', 'login');
    // LimeSurvey 7 does not allow it
    t.equal((await site.user('bob')).email, site.major === 6 ? 'jane@example.com' : 'bob@example.com', 'email');
    await site.add('kim', { mail: 'jane@example.com' });
    const answer = await login(site, 'kim');
    t.equal(answer.in, site.major === 6, 'a new user with that email gets in');
    if (site.major > 6) {
      t.match(answer.error, NOT_USABLE, 'message for the new user');
      t.match(await site.log(), /LimeSurvey refused to create the user: .*email/i, 'log');
    }
  }],

  // -------------------------------------------------------------------------------------------------- Groups
  ['groups: only the existing ones, unless they can be created', async (site, t) => {
    await site.set({ groupattribute: 'departmentNumber' });
    await site.addGroup('sales');
    await login(site, 'jane');
    t.equal(await site.groupsOf('jane'), 'sales', 'when the user is created');
    await site.set({ auto_create_group: '1' });
    await login(site, 'jane');
    t.equal(await site.groupsOf('jane'), 'Research,sales', 'with the creation of groups');
    t.equal(await site.groupsOf('admin'), 'Research', 'the owner of the new group is a member');
    await login(site, 'jane');
    t.equal(await site.rows('SELECT name, COUNT(*) FROM lime_user_groups GROUP BY name ORDER BY name'), [['Research', '1'], ['sales', '1']], 'groups');
  }],
  ['groups: the ones that are not in LDAP are removed only with the setting', async (site, t) => {
    await site.set({ groupattribute: 'departmentNumber', auto_create_group: '1' });
    await login(site, 'jane');
    const [manual, uid] = [await site.addGroup('Manual'), (await site.user('jane')).uid];
    const own = await site.addGroup('Own', uid);
    await site.sql(`INSERT INTO lime_user_in_groups (ugid, uid) VALUES (${manual}, ${uid}), (${own}, ${uid})`);
    await site.person('jane', { departmentNumber: ['Sales'] });
    await login(site, 'jane');
    t.equal(await site.groupsOf('jane'), 'Manual,Own,Research,Sales', 'setting off');
    await site.set({ sync_group: '1', groupattribute: '' });
    await login(site, 'jane');
    t.equal(await site.groupsOf('jane'), 'Manual,Own,Research,Sales', 'setting on, without an attribute');
    await site.set({ groupattribute: 'departmentNumber' });
    await login(site, 'jane');
    t.equal(await site.groupsOf('jane'), 'Own,Sales', 'setting on');
    await site.person('jane', { departmentNumber: [] });
    await login(site, 'jane');
    t.equal(await site.groupsOf('jane'), 'Own', 'no value in LDAP');
  }],
  ['groups: names that are too long, HTML and accents', async (site, t) => {
    await site.set({ groupattribute: 'departmentNumber', auto_create_group: '1' });
    await site.person('jane', { departmentNumber: ['A name of more than twenty characters', '<i>Ventas</i>', 'Éditors', '12345678901234567890'] });
    await site.addGroup('Editors');
    t.equal(seen(await login(site, 'jane')), 'in', 'login');
    const groups = await site.groupsOf('jane');
    t.noMatch(groups, /A name|<i>/, 'groups');
    t.match(groups, /12345678901234567890/, 'groups');
    t.match(groups, /Ventas/, 'groups');
    t.noMatch(groups, /\bEditors/, 'the group Editors is not Éditors');
    t.match(await site.log(), /Group not created, its name has more than 20 characters/, 'log');
  }],
  ['groups: first part of the DNs of memberOf', async (site, t) => {
    await site.set({ groupattribute: 'memberOf', auto_create_group: '1', names_from_dn: '1' });
    t.equal(seen(await login(site, 'jane')), 'in', 'login');
    t.equal(await site.groupsOf('jane'), 'limesurvey,Señores', 'groups');
  }],

  // --------------------------------------------------------------------------------------------------- Roles
  ['roles: only the existing ones, unless they can be created', async (site, t) => {
    await site.set({ roleattribute: 'employeeType' });
    t.equal(seen(await login(site, 'jane')), 'in', 'login without the role');
    t.equal(await site.rolesOf('jane'), '', 'roles');
    await site.set({ auto_create_role: '1' });
    t.equal(seen(await login(site, 'jane')), 'in', 'login that creates the role');
    t.equal(await site.rolesOf('jane'), 'Editors', 'roles');
    t.equal(seen(await login(site, 'jane')), 'in', 'login with the role');
    t.equal(await site.rows(`SELECT permission, read_p FROM lime_permissions WHERE entity = 'role'`), [['auth_ldap', '1']], 'permissions of the role');
  }],
  ['roles: when the user is created', async (site, t) => {
    await site.set({ roleattribute: 'employeeType', sync_role: '1' });
    await site.addRole('editors');
    t.equal(seen(await login(site, 'jane')), 'in', 'first login');
    t.equal(await site.rolesOf('jane'), 'editors', 'roles');
    t.equal(seen(await login(site, 'jane')), 'in', 'second login');
    await site.person('jane', { employeeType: [] });
    t.equal(seen(await login(site, 'jane')), 'in', 'login without the role in LDAP');
    t.equal(await site.rolesOf('jane'), '', 'roles without the role in LDAP');
    t.equal(seen(await login(site, 'jane')), 'in', 'next login');
  }],
  ['roles: one without the LDAP permission does not lock the user out', async (site, t) => {
    await site.set({ roleattribute: 'employeeType' });
    await site.addRole('Editors', ['surveys']);
    for (const time of ['first', 'second']) t.equal(seen(await login(site, 'jane')), 'in', `${time} login`);
    t.equal(await site.rolesOf('jane'), '', 'roles');
    t.match(await site.log(), /Roles not assigned to "jane": none of them \(Editors\) has the permission/, 'log');
    await site.addRole('LDAP users');
    await site.person('jane', { employeeType: ['Editors', 'LDAP users'] });
    for (const time of ['third', 'fourth']) t.equal(seen(await login(site, 'jane')), 'in', `${time} login`);
    t.equal(await site.rolesOf('jane'), 'Editors,LDAP users', 'roles with one that has the permission');
  }],
  ['roles: superadministrator only if the setting allows it', async (site, t) => {
    await site.set({ roleattribute: 'employeeType' });
    await site.addRole('Editors', ['superadmin', 'auth_ldap']);
    t.equal(seen(await login(site, 'jane')), 'in', 'login');
    t.equal(await site.rolesOf('jane'), '', 'roles with the setting off');
    t.match(await site.log(), /Role "Editors" not assigned to "jane": it has the superadministrator permission/, 'log');
    await site.set({ allow_superadmin_role: '1' });
    for (const time of ['second', 'third']) t.equal(seen(await login(site, 'jane')), 'in', `${time} login`);
    t.equal(await site.rolesOf('jane'), 'Editors', 'roles with the setting on');
    await site.set({ allow_superadmin_role: '', sync_role: '1' });
    t.equal(seen(await login(site, 'jane')), 'in', 'login with the setting off again');
    t.equal(await site.rolesOf('jane'), 'Editors', 'the role that they had, and that LDAP has');
  }],
  ['roles: one with only the superadministrator permission does not lock the user out', async (site, t) => {
    await site.set({ roleattribute: 'employeeType', allow_superadmin_role: '1' });
    await site.addRole('Editors', ['superadmin']);
    for (const time of ['first', 'second', 'third']) t.equal(seen(await login(site, 'jane')), 'in', `${time} login`);
    // In 6.0.7, it does not include the LDAP permission
    t.equal(await site.rolesOf('jane'), site.version.startsWith('6.0.') ? '' : 'Editors', 'roles');
  }],
  ['roles: a superadministrator does not get a role that hides it', async (site, t) => {
    await site.set({ roleattribute: 'employeeType', auto_create_role: '1', sync_role: '1' });
    await site.addUser('jane', { permissions: ['auth_ldap', 'superadmin'] });
    t.equal(seen(await login(site, 'jane')), 'in', 'login');
    t.equal(await site.rolesOf('jane'), '', 'roles');
  }],
  ['roles: first part of the DNs of memberOf, and another name with accents', async (site, t) => {
    await site.set({ roleattribute: 'memberOf', names_from_dn: '1' });
    await site.addRole('Senores');
    await site.addRole('Limesurvey');
    t.equal(seen(await login(site, 'jane')), 'in', 'login');
    t.equal(await site.rolesOf('jane'), 'Limesurvey', 'roles');
  }],
  ['roles: the one of the core setting for the new users', async (site, t) => {
    const [good, bad] = [await site.addRole('New users'), await site.addRole('No LDAP', ['surveys'])];
    await site.set({ autocreaterole: String(good) });
    t.equal(seen(await login(site, 'jane')), 'in', 'login');
    t.equal(await site.rolesOf('jane'), 'New users', 'role');
    await site.set({ autocreaterole: String(bad) });
    for (const time of ['first', 'second']) t.equal(seen(await login(site, 'bob')), 'in', `${time} login of bob`);
    t.equal(await site.rolesOf('bob'), '', 'a role without the LDAP permission');
  }, (site) => site.major === 7 && site.minor >= 12],

  // --------------------------------------------------------------------------------------------------- Hooks
  ['hooks: from application/config, and before the folder of the plugin', async (site, t) => {
    await site.hooks({ authorize_user_creation: `return $user_data['user'] !== 'bob';` }, 'plugin');
    t.match((await login(site, 'bob')).error, NOT_USABLE, 'creation refused by the file of the plugin folder');
    await site.hooks({ authorize_user: `return $user->users_name !== 'jane' || $ldap_entry[0]['mail'][0] !== 'jane@example.com';` });
    t.equal(seen(await login(site, 'bob')), 'in', 'the file of application/config is used instead');
    t.equal(seen(await login(site, 'jane')), 'in', 'creation of jane');
    t.match((await login(site, 'jane')).error, NOT_USABLE, 'existing user refused');
    t.match(await site.log(), /not authorized by auth_ldap_hook_authorize_user\b/, 'log');
  }],
  ['hooks: groups, roles and user data', async (site, t) => {
    await site.set({ auto_create_group: '1', auto_create_role: '1' });
    await site.hooks({
      extend_groups: `$groups[] = $updating ? 'Old' : 'New'; return $groups;`,
      extend_roles: `$roles[] = 'From hook'; return $roles;`,
      modify_userdata: `$user_data['name'] = strtoupper($user_data['name']); $user_data['user'] = 'other'; return $user_data;`,
    });
    for (const time of ['first', 'second']) t.equal(seen(await login(site, 'jane')), 'in', `${time} login`);
    t.equal((await site.users()).map(({ user, name }) => [user, name]), [['jane', 'JANE DOE']], 'users');
    t.equal(await site.groupsOf('jane'), 'New,Old', 'groups');
    t.equal(await site.rolesOf('jane'), 'From hook', 'roles');
  }],

  // ------------------------------------------------------------------------------------------- Second factor
  ...[0, 10].map((priority) => [`second factor: asked for in the login page (priority ${priority})`, async (site, t) => {
    await site.set({ groupattribute: 'departmentNumber', auto_create_group: '1' });
    await login(site, 'jane');
    await site.sql(`UPDATE lime_plugins SET priority = ${priority} WHERE id = ${site.pluginId}; DELETE FROM lime_user_in_groups`);
    await site.activate('TwoFactorAdminLogin', 5);
    await site.exec(['php', '/tmp/second_factor_key.php', String((await site.user('jane')).uid), 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP']);
    const form = await new Visitor(site).request('admin/authentication/sa/login?authMethod=AuthLDAPExtended');
    t.ok(form.html.includes('name="twofactor"'), 'the login page has a field for the code');
    for (const [what, extra, query] of [['no code', {}], ['empty code', { twofactor: '' }], ['wrong code', { twofactor: '000000' }], ['one-time password', { onepass: '1' }], ['one-time password in the address', {}, '?onepass=1'], ['empty one-time password', { onepass: '' }]]) {
      const answer = await login(site, 'jane', site.password, { extra, query });
      t.ok(!answer.in, `${what} does not get in`);
      t.match(answer.error, /2FA|Authentication key/, what);
    }
    t.equal(await site.groupsOf('jane'), '', 'groups before the right code');
    t.match((await login(site, 'jane', 'wrong', { extra: { twofactor: totp() } })).error, WRONG, 'wrong password and right code');
    t.equal(seen(await login(site, 'jane', site.password, { extra: { twofactor: totp() } })), 'in', 'right code');
    t.equal(await site.groupsOf('jane'), 'Research,Sales', 'groups after the right code');
    t.equal(seen(await login(site, 'bob')), 'in', 'bob does not have a key');
    t.ok(!isKey(await site.api('get_session_key', 'jane', site.password, 'AuthLDAPExtended')), 'the API gives no session key');
    t.ok(isKey(await site.api('get_session_key', 'bob', site.password, 'AuthLDAPExtended')), 'the API works for who does not have a key');
  }, (site) => !site.asksSecondFactor]),
  ['second factor: LimeSurvey asks for it in the next page', async (site, t) => {
    await login(site, 'jane');
    await site.activate('TwoFactorAdminLogin', 5);
    await site.exec(['php', '/tmp/second_factor_key.php', String((await site.user('jane')).uid), 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP']);
    const answer = await login(site, 'jane');
    t.ok(!answer.in, 'the password is not enough');
    t.match(answer.page.html, /2FA|authenticat\w+ (app|code)/i, 'next page');
    t.equal(seen(await login(site, 'bob')), 'in', 'bob does not have a key');
  }, (site) => site.asksSecondFactor],

  // ------------------------------------------------------------------------------------------------ Settings
  ['settings: saving the page without changes keeps everything', async (site, t) => {
    const settings = { ...SIMPLE_BIND, ldapmode: 'searchandbind', searchuserattribute: 'uid', usersearchbase: PEOPLE, server: 'ldap.example.com', ldapversion: '3', ldaptls: '1', binddn: `uid=bob,${PEOPLE}`, bindpwd: site.password, groupattribute: 'departmentNumber', sync_role: '1', auto_update_users: undefined };
    await site.set(settings);
    const { page, save } = await settingsPage(site);
    t.ok(!page.html.includes(site.password), 'the password is not in the page');
    t.ok(!page.html.includes('AuthLDAPExtended.php'), 'no errors in the page');
    const saved = await save();
    t.match(saved.html, /settings were saved/, 'message');
    for (const [key, value] of Object.entries(settings)) {
      if (['bindpwd', 'auto_update_users'].includes(key)) continue;
      t.equal(await site.setting(key), value, key);
    }
    t.equal(await site.setting('auto_update_users'), '1', 'the update of the users, on by default');
    t.ok(!Number(await site.setting('sync_group')), 'removing groups, off by default');
    await site.set({ server: 'ldap://localhost', ldapversion: '3', ldaptls: '' });
    t.equal(seen(await login(site, 'jane')), 'in', 'login with the stored password of the search account');
  }],
  ['settings: the password of the search account is stored encrypted', async (site, t) => {
    const inDatabase = async () => (await site.rows(`SELECT value FROM lime_plugin_settings WHERE plugin_id = ${site.pluginId} AND \`key\` = 'bindpwd'`))[0]?.[0] ?? '';
    // As 1.0.0 stored it: it is encrypted when the page is saved, without typing it again
    await site.set({ binddn: `uid=bob,${PEOPLE}`, bindpwd: site.password });
    await (await settingsPage(site)).save();
    t.ok((await inDatabase()).length > 20 && !(await inDatabase()).includes(site.password), 'the one of an earlier version, after saving the page');
    t.equal(seen(await login(site, 'jane')), 'in', 'login with the one of an earlier version');
    await site.set({ bindpwd: undefined });
    const { save } = await settingsPage(site);
    await save({ bindpwd: site.password });
    const stored = await site.rows(`SELECT value FROM lime_plugin_settings WHERE plugin_id = ${site.pluginId} AND \`key\` = 'bindpwd'`);
    t.ok(stored[0]?.[0].length > 20 && !stored[0][0].includes(site.password), 'value in the database');
    t.equal(seen(await login(site, 'jane')), 'in', 'login');
    await (await settingsPage(site)).save();
    t.equal(seen(await login(site, 'jane')), 'in', 'login after saving again');
    await (await settingsPage(site)).save({ bindpwd: '' });
    t.match((await login(site, 'jane')).error, NOT_AVAILABLE, 'login after deleting the password');
  }],
  ['settings: the hidden ones are kept when the mode changes', async (site, t) => {
    const { save } = await settingsPage(site);
    await save({ ldapmode: 'simplebind' });
    t.equal([await site.setting('ldapmode'), await site.setting('usersearchbase'), await site.setting('searchuserattribute')], ['simplebind', PEOPLE, 'uid'], 'simple bind');
    const { page, save: saveAgain } = await settingsPage(site);
    t.match(page.html, /name="userprefix"/, 'field of the simple bind');
    await saveAgain({ userprefix: 'uid=', domainsuffix: `,${PEOPLE}` });
    t.equal(seen(await login(site, 'jane')), 'in', 'login with simple bind');
    await (await settingsPage(site)).save({ ldapmode: 'searchandbind' });
    t.equal(await site.setting('userprefix'), 'uid=', 'prefix');
    t.equal(seen(await login(site, 'jane')), 'in', 'login with search and bind');
  }],
  ['settings: boxes can be turned on and off', async (site, t) => {
    await (await settingsPage(site)).save({ sync_group: '1', auto_update_users: null });
    t.equal([Boolean(Number(await site.setting('sync_group'))), Boolean(Number(await site.setting('auto_update_users')))], [true, false], 'values');
    await (await settingsPage(site)).save();
    t.equal([Boolean(Number(await site.setting('sync_group'))), Boolean(Number(await site.setting('auto_update_users')))], [true, false], 'values after saving again');
    await (await settingsPage(site)).save({ sync_group: null, auto_update_users: '1' });
    t.equal([Boolean(Number(await site.setting('sync_group'))), Boolean(Number(await site.setting('auto_update_users')))], [false, true], 'the opposite');
  }],
  ['settings: warnings', async (site, t) => {
    const text = async () => { const { page } = await settingsPage(site); return page.html.match(/<div class="alert alert-warning" role="alert"><ul[\s\S]*?<\/ul>/)?.[0] ?? ''; };
    t.equal(await text(), '', 'none with the settings of these checks');
    await site.set({ server: 'ldap.example.com', usersearchbase: '', groupsearchbase: GROUPS, sync_group: '1', sync_role: '1' });
    await site.hooks({ extend_groups: 'return [];' }, 'plugin');
    const warnings = await text();
    for (const part of [/without encryption/, /Nobody can log in/, /group restriction is not applied/, /groups are not removed/, /roles are not removed/, /application\/config\/auth_ldap_hooks\.php/]) t.match(warnings, part, 'warnings');
    await site.set({ server: 'ldaps://ldap.example.com' });
    t.noMatch(await text(), /without encryption/, 'warnings with ldaps');
  }],
  ['settings: activation is refused while AuthLDAP is active', async (site, t) => {
    await site.sql(`UPDATE lime_plugins SET active = 0 WHERE id = ${site.pluginId}`);
    await site.activate('AuthLDAP');
    const visitor = await administrator(site);
    const activate = async () => {
      const list = await visitor.request('admin/pluginmanager/sa/index');
      return visitor.post('admin/pluginmanager/sa/activate', { YII_CSRF_TOKEN: Visitor.token(list), pluginId: String(site.pluginId) });
    };
    const isActive = async () => (await site.rows(`SELECT active FROM lime_plugins WHERE id = ${site.pluginId}`))[0][0];
    t.match((await activate()).html, /Deactivate the core plugin AuthLDAP first/, 'message');
    t.equal(await isActive(), '0', 'active');
    await site.sql(`UPDATE lime_plugins SET active = 0 WHERE name = 'AuthLDAP'`);
    await activate();
    t.equal(await isActive(), '1', 'active without AuthLDAP');
  }],

  // ----------------------------------------------------------------------------------------- User management
  ['user management: adds LDAP users', async (site, t) => {
    await site.set({ groupattribute: 'departmentNumber', auto_create_group: '1' });
    const visitor = await administrator(site);
    const add = async (name, email = '', fullName = '') => {
      const list = await visitor.request('userManagement/index');
      return (await visitor.post('userManagement/applyEdit', { YII_CSRF_TOKEN: Visitor.token(list), 'User[uid]': '', 'User[users_name]': name, 'User[email]': email, 'User[full_name]': fullName, 'login_methods[]': 'auth_ldap' })).html;
    };
    t.match(await add('jane'), /"success":\s*true/, 'jane');
    t.equal((await site.users()).map(({ user, name, email }) => [user, name, email]), [['jane', 'Jane Doe', 'jane@example.com']], 'user with the data of LDAP');
    t.equal(await site.groupsOf('jane'), 'Research,Sales', 'groups');
    t.equal(seen(await login(site, 'jane')), 'in', 'login');
    t.match(await add('JANE'), /already exists/, 'a user that exists');
    t.match(await add('nobody'), /not found in LDAP/, 'a user that is not in LDAP');
    await site.set(SIMPLE_BIND);
    t.match(await add('bob'), /Fill in the email address/, 'simple bind without email');
    t.match(await add('bob', 'bob-form@example.com', 'Bob Form'), /"success":\s*true/, 'simple bind with email');
    t.equal((await site.user('bob')).email, 'bob-form@example.com', 'email of the form');
    t.equal(seen(await login(site, 'bob')), 'in', 'login of bob');
  }, (site) => site.major === 7 && site.minor >= 9],

  // ---------------------------------------------------------------------------------------------------- Rest
  ['log: only if it is on', async (site, t) => {
    await login(site, 'jane');
    const log = await site.log();
    t.match(log, /User created: jane \| jane@example.com \| Jane Doe/, 'log');
    t.match(log, /"jane" logged in/, 'log');
    t.ok(!log.includes(site.password), 'no passwords in the log');
    t.equal(log.match(/"jane" logged in/g)?.length, 1, 'times that a message is written');
    await site.set({ audit: '' });
    await login(site, 'jane');
    t.equal((await site.log()).length, log.length, 'size of the log when it is off');
  }],
  ['login page: name of the method', async (site, t) => {
    const page = () => new Visitor(site).request('admin/authentication/sa/login').then((p) => p.html);
    const option = (html) => html.match(/<option[^>]*value="AuthLDAPExtended"[^>]*>([^<]*)/)?.[1].trim();
    t.equal(option(await page()), 'LDAP', 'alone');
    await site.activate('AuthLDAP');
    t.equal(option(await page()), 'LDAPExtended', 'with the core plugin active');
  }],
  ['package: the ZIP is installed and updated in the Plugin Manager', async (site, t) => {
    const zip = (builtZip ??= execFileSync(fileURLToPath(new URL('../build.sh', import.meta.url)), { encoding: 'utf8' }).trim());
    const settings = await site.rows(`SELECT \`key\`, value FROM lime_plugin_settings WHERE plugin_id = ${site.pluginId} ORDER BY \`key\``);
    try {
      await site.exec(['touch', '/srv/limesurvey/upload/plugins/AuthLDAPExtended/old-file.php']);
      const visitor = await administrator(site);
      t.match((await visitor.installZip(zip)).html, /successfully updated/, 'update');
      t.equal((await site.exec(['sh', '-c', 'ls /srv/limesurvey/upload/plugins/AuthLDAPExtended'])).split('\n').includes('old-file.php'), false, 'LimeSurvey keeps the files of the folder');
      t.equal(await site.rows(`SELECT \`key\`, value FROM lime_plugin_settings WHERE plugin_id = ${site.pluginId} ORDER BY \`key\``), settings, 'settings after the update');
      t.equal(seen(await login(site, 'jane')), 'in', 'login after the update');

      await site.sql(`DELETE FROM lime_plugin_settings WHERE plugin_id = ${site.pluginId}; DELETE FROM lime_plugins WHERE id = ${site.pluginId}`);
      await site.exec(['rm', '-r', '/srv/limesurvey/upload/plugins/AuthLDAPExtended']);
      t.match((await visitor.installZip(zip)).html, /successfully installed/, 'installation');
      await site.look();
      const list = await visitor.request('admin/pluginmanager/sa/index');
      await visitor.post('admin/pluginmanager/sa/activate', { YII_CSRF_TOKEN: Visitor.token(list), pluginId: String(site.pluginId) });
      t.equal(await site.rows(`SELECT active FROM lime_plugins WHERE id = ${site.pluginId}`), [['1']], 'active');
      const { page, save } = await settingsPage(site);
      t.match(page.html, /name="usersearchbase"/, 'settings page of a new installation');
      await save({ server: 'ldap://localhost', searchuserattribute: 'uid', usersearchbase: PEOPLE, ldapmode: 'searchandbind', mailattribute: 'mail', fullnameattribute: 'cn', autocreate: '1' });
      t.equal(await site.setting('ldapversion'), '3', 'version of LDAP');
      t.equal(seen(await login(site, 'bob')), 'in', 'login with only the settings of the page');
    } finally {
      await site.installPlugin();
      await site.look();
    }
  }],
  ['files: a direct request shows nothing', async (site, t) => {
    for (const file of ['AuthLDAPExtended.php', 'AuthLDAPExtendedRefusal.php', 'auth_ldap_hooks.dist.php']) {
      const response = await fetch(`${site.url}/upload/plugins/AuthLDAPExtended/${file}`);
      t.equal(await response.text(), 'No direct script access allowed', file);
    }
  }],
];

/** Someone who can see the settings */
async function administrator(site) {
  const visitor = new Visitor(site);
  if (!(await visitor.login('admin', site.password, { method: 'Authdb' })).in) throw new Error('the administrator cannot log in');
  return visitor;
}

/** The settings page of the plugin, and a function that saves it with some changes. null unticks a box */
async function settingsPage(site) {
  const visitor = await administrator(site);
  const url = `admin/pluginmanager/sa/configure/id/${site.pluginId}`;
  const page = await visitor.request(url);
  return {
    page,
    save(changes = {}) {
      const fields = Visitor.form(page, 'ldapmode').filter(([name]) => !(name in changes));
      for (const [name, value] of Object.entries(changes)) if (value !== null) fields.push([name, value]); else fields.push([name, '0']);
      return visitor.post(url, fields);
    },
  };
}
