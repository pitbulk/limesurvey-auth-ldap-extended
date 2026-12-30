# Tests

`run.mjs` starts real LimeSurvey sites in Docker, each one with its MariaDB and an OpenLDAP server, installs the plugin and checks it from outside: login page, API, settings page, user management, database and log. It needs Docker and Node 20 or later, and nothing else.

```
node tests/run.mjs                      all the versions
node tests/run.mjs 6.17.19 7.16.0       only these ones
node tests/run.mjs --only roles 7       the checks with "roles" in their name, in LimeSurvey 7
node tests/run.mjs --keep 7.16.0        leaves the sites running, and the next run with --keep uses them
```

- `--sites <n>`: sites that share the checks of each version (2 by default). Each one needs about 350 MB of memory.
- `--build`: makes the images again.
- `LS_SOURCES=<folder>`: LimeSurvey already downloaded, in folders such as `ls-7.16.0`. Without it, the script downloads them to `tests/.work`.
- `PLUGIN_FOLDER=<folder>`: another copy of the plugin.

The first run makes an image of about 1.3 GB for each version, which share a part. The names of the images start with `ldapextended-test`, and the ones of the containers and networks with `ldapextended-test-`. The passwords are random and different in each site.

`checks.mjs` has the checks, `site.mjs` the site, and `site/` the files of the containers. To add a version of LimeSurvey, write its tag in `VERSIONS`, in `run.mjs`.

Not covered: a real Active Directory (`site/ad_proxy.php` only imitates its login names), PostgreSQL and SQL Server.
