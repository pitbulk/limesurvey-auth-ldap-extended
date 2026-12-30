// Checks the plugin inside real LimeSurvey sites, each with its own MariaDB and OpenLDAP. See README.md
//   node tests/run.mjs [--only <text>] [--keep] [--sites <n>] [--build] [--ad] [version ...]
// --keep leaves the sites running, and the next run uses them. --sites is how many share the checks of each version.
// --build makes the images again. --ad runs the checks with an Active Directory domain, instead of the other ones
import { register, Site } from './site.mjs';
import { tests as general } from './checks.mjs';
import { Domain, tests as withDomain } from './ad.mjs';

const VERSIONS = {
  '6.0.7+230515': '8.1', // the first version of LimeSurvey 6 in config.xml
  '6.17.19+260832': '8.3',
  '7.0.15+260910': '8.3',
  '7.16.0+261221': '8.3',
  '7.11.0+261116': '8.3', // the last one where this plugin asks for the second factor
};
const args = process.argv.slice(2);
const only = args.includes('--only') ? args.splice(args.indexOf('--only'), 2)[1].toLowerCase() : '';
const keep = args.includes('--keep') && args.splice(args.indexOf('--keep'), 1);
if (args.includes('--build')) args.splice(args.indexOf('--build'), 1);
const domain = args.includes('--ad') && args.splice(args.indexOf('--ad'), 1) && new Domain();
const tests = domain ? withDomain : general;
const share = args.includes('--sites') ? Number(args.splice(args.indexOf('--sites'), 2)[1]) : 2;
const versions = Object.keys(VERSIONS).filter((v) => !args.length || args.some((a) => v === a || v.startsWith(`${a}.`) || v.startsWith(`${a}+`)));
if (!versions.length) throw new Error(`Versions: ${Object.keys(VERSIONS).join(', ')}`);

const sites = versions.flatMap((version) => Array.from({ length: share }, (_, i) => new Site({ version, php: VERSIONS[version], port: 8480 + 10 * i + Object.keys(VERSIONS).indexOf(version) })));
const chosen = tests.filter(([name]) => name.toLowerCase().includes(only));
const record = await register({ repo: 'limesurvey-auth-ldap-extended', suite: domain ? 'ad' : 'site', sites: sites.map((s) => `localhost:${s.port}`), steps: ['checks'], expectSeconds: 600 });
const clean = async () => {
  if (domain) await domain.stop();
  if (!keep) await Promise.all(sites.map((s) => s.stop()));
};
process.on('SIGINT', async () => { await clean(); record?.end('stopped'); process.exit(130); });

class Checker {
  constructor() { this.failures = []; }
  equal(actual, expected, what) {
    if (JSON.stringify(actual) !== JSON.stringify(expected)) this.failures.push(`${what}: ${JSON.stringify(actual)} instead of ${JSON.stringify(expected)}`);
  }
  ok(value, what) { if (!value) this.failures.push(what); }
  match(text, pattern, what) { if (!pattern.test(text)) this.failures.push(`${what}: ${JSON.stringify(String(text).slice(0, 500))} does not match ${pattern}`); }
  noMatch(text, pattern, what) { if (pattern.test(text)) this.failures.push(`${what}: ${JSON.stringify(String(text).match(pattern)[0])} should not be there`); }
}

const builds = {};
const queues = {};
async function check(site) {
  const label = site.version.split('+')[0].padEnd(8);
  try {
    await (builds[site.image] ??= site.build());
    if (!(keep && await site.reuse())) await site.start();
    if (domain) { await domainStart; await domain.join(site); }
  } catch (error) {
    console.log(`${label} did not start: ${error.message}`);
    return { site, results: [{ name: 'start', failures: [error.message] }] };
  }
  const results = [];
  // Each site takes the next check that nobody has done
  const pending = (queues[site.version] ??= [...chosen]);
  while (pending.length) {
    const [name, test, applies] = pending.shift();
    if (applies && !applies(site)) { results.push({ name, skipped: true }); continue; }
    const t = new Checker();
    const start = Date.now();
    try {
      await site.reset();
      await test(site, t);
    } catch (error) {
      t.failures.push(`the check broke: ${error.stack.split('\n').slice(0, 3).join(' ')}`);
    }
    const phpErrors = (await site.exec(['sh', '-c', 'cat /tmp/php_errors.log 2>/dev/null; rm -f /tmp/php_errors.log'])).split('\n').filter((l) => l.includes('AuthLDAPExtended') || l.includes('auth_ldap_hooks'));
    if (phpErrors.length) t.failures.push(`errors of PHP: ${phpErrors.slice(0, 3).join(' / ')}`);
    // LimeSurvey does not load a plugin again after an error, and nothing in its pages says so
    const [[loadError, message]] = await site.rows(`SELECT COALESCE(load_error, 0), COALESCE(load_error_message, '') FROM lime_plugins WHERE id = ${site.pluginId}`);
    if (loadError !== '0') t.failures.push(`LimeSurvey could not load the plugin: ${message}`);
    if (t.failures.length) console.log(`${label} FAILED ${name}\n${t.failures.map((f) => `           ${f}`).join('\n')}`);
    results.push({ name, failures: t.failures, seconds: (Date.now() - start) / 1000 });
  }
  return { site, results };
}

record?.stepStart('checks');
const domainStart = domain ? domain.start() : null;
domainStart?.catch(() => {}); // the sites say it
const all = await Promise.all(sites.map(check));
await clean();
console.log('');
for (const version of versions) {
  const parts = all.filter(({ site }) => site.version === version);
  const results = parts.flatMap((p) => p.results);
  const count = (filter) => results.filter(filter).length;
  console.log(`LimeSurvey ${version} (PHP ${VERSIONS[version]}): ${count((r) => r.failures && !r.failures.length)} passed, ${count((r) => r.failures?.length)} failed, ${count((r) => r.skipped)} do not apply`);
  if (keep) for (const { site } of parts) console.log(`  ${site.url}/index.php/admin (user admin; password: docker exec ${site.name}-web cat /tmp/password)`);
}
if (process.env.TIMES) for (const r of all.flatMap((a) => a.results).filter((r) => r.seconds).sort((a, b) => b.seconds - a.seconds).slice(0, 12)) console.log(r.seconds.toFixed(1), r.name);
const failed = all.some(({ results }) => results.some((r) => r.failures?.length));
record?.stepEnd('checks', failed ? 'failed' : 'passed');
record?.end(failed ? 'failed' : 'passed');
process.exit(failed ? 1 : 0);
