# AuthLDAPExtended

LDAP login for the administration of LimeSurvey 6 and 7. It replaces the core plugin AuthLDAP, has all its settings, and adds:

- Update of the full name and the email from LDAP at every login.
- User groups from an LDAP attribute. The groups that do not exist can be created, and the ones that are not in LDAP can be removed.
- User roles from an LDAP attribute, in the same way.
- A log of the logins, the errors, and the changes of users, groups and roles.
- Hooks: PHP functions of your own to decide who can log in, and to change the data, the groups and the roles.

This page is a summary. The complete guide, with images: [PDF](LimeSurvey_AuthLDAPExtended_1.1.1.pdf), [Word](LimeSurvey_AuthLDAPExtended_1.1.1.docx).

The changes of each version: [CHANGELOG.md](AuthLDAPExtended/CHANGELOG.md).

## Requirements

- LimeSurvey 6.x or 7.x. Tested with 6.0.7, 6.17.19, 7.0.15, 7.11.0 and 7.16.0.
- PHP with the ldap extension. To see it: Configuration > Settings > Global, link "Show PHPInfo".
- The core plugin AuthLDAP must not be active.

## Install

1. Download `AuthLDAPExtended-<version>.zip` from the [releases](https://github.com/pitbulk/limesurvey-auth-ldap-extended/releases). Do not use "Source code (zip)": LimeSurvey cannot install it. You can also build the package with `./build.sh`.
2. Go to Configuration > Settings > Plugins. If AuthLDAP is active, copy its settings (they are not imported) and deactivate it.
3. Click "Upload & install", select the ZIP, and then activate AuthLDAPExtended.
4. Click its name to open the settings.

**To update**, install the new ZIP in the same way. LimeSurvey replaces the folder of the plugin: if you customized `auth_ldap_hooks.php`, copy it first to `application/config/`. The settings are kept.

## Settings

Examples with the mode "Search and bind", which is the recommended one:

| Setting | OpenLDAP | Active Directory |
|---|---|---|
| LDAP server | `ldaps://ldap.example.com` | `ldaps://dc1.example.com` |
| LDAP version | LDAPv3 | LDAPv3 |
| Follow referrals | Off | Off |
| LDAP attribute with the username | `uid` | `sAMAccountName` |
| Base DN of the users | `ou=people,dc=example,dc=com` | `OU=Staff,DC=example,DC=com` |
| DN of the search account | `cn=limesurvey,ou=services,dc=example,dc=com` | `limesurvey@example.com` |
| LDAP attribute of email address | `mail` | `mail` |
| LDAP attribute of full name | `cn` | `displayName` |
| Base DN and filter for group restriction (optional) | `ou=groups,dc=example,dc=com` and `(&(cn=limesurvey)(member=$userdn))` | `OU=Groups,DC=example,DC=com` and `(&(cn=limesurvey)(member=$userdn))` |

With the mode "Simple bind" there is no search account. The login name is the prefix, the username and the suffix:

- OpenLDAP: prefix `uid=` and suffix `,ou=people,dc=example,dc=com`.
- Active Directory: prefix `EXAMPLE\` (the name of the domain) and no suffix. Fill in also `sAMAccountName` as the attribute with the username, and the base DN of the users: without them the plugin cannot find the entry of the user, and so it does not know the email, the name, the groups and the roles.

Use `ldaps://` or Start-TLS. If the certificate of the LDAP server is not signed by a known authority, add the certificate of the authority to the LDAP configuration of the web server (`TLS_CACERT` in `ldap.conf`).

**To test**, stay logged in as administrator and try the login in a private window. After three failed logins, LimeSurvey blocks the IP address for 10 minutes. If something fails, turn on "Enable logger" and read `tmp/runtime/plugin.log`. With Active Directory, it also says if the account is disabled, has expired or is locked, or if the user must change the password.

## Users

With "Automatically create user if it exists in LDAP server", the user is created at the first login. The LDAP entry needs a valid email.

If it is off, add the users before:

- LimeSurvey 7.9 or later: in the user management, choose "Use LDAP authentication" when you add the user.
- Earlier versions: add the user with the same username as in LDAP, and then tick "Use LDAP authentication" in the permissions of the user.

If two entries of LDAP have the same username in the same base DN, the login is refused. With several base DNs, the first one that has the user is used.

## Groups and roles

Write in "LDAP attribute with the group names" and "LDAP attribute with the role names" the attributes that have the names, for example `departmentNumber` and `employeeType`. With `memberOf`, turn on "Use only the first part of the DNs": `cn=Sales,ou=groups,dc=example,dc=com` becomes `Sales`.

- At each login the user is added to the groups and roles that have the names in LDAP. The others are kept, unless "Remove the groups that are not in LDAP" or "Remove the roles that are not in LDAP" is on. Then the ones assigned by hand are removed too.
- The name of a group in LimeSurvey has 20 characters at most. The longer names are ignored.
- **A user with a role only has the permissions of their roles**, not the ones given to the user directly. So one of the roles needs the permission "Use LDAP authentication". If none has it, the roles are not assigned, because the user could not log in again.
- The roles with the superadministrator permission are only assigned if "Allow LDAP to assign superadministrator roles" is on.
- The roles of a superadministrator, and of the initial administrator, are not changed.

## Second factor (2FA)

Users with a key of the plugin TwoFactorAdminLogin are always asked for its code: in a second page since LimeSurvey 7.12, and in the login page in the earlier versions. In these, a user with a key cannot open a session of the API (RemoteControl) with LDAP.

## Hooks

Copy `AuthLDAPExtended/auth_ldap_hooks.dist.php` to `application/config/auth_ldap_hooks.php` and change its functions there. Keep all of them. For example, to refuse the users of a department:

```php
function auth_ldap_hook_authorize_user_creation($authLdapExtended, $ldap_entry, $user_data)
{
    return ($ldap_entry[0]['departmentnumber'][0] ?? '') !== 'External';
}
```

`$ldap_entry` only has the attributes named in the settings, in lowercase.

## Development

See [tests/README.md](tests/README.md).

## Support

Create an [issue](https://github.com/pitbulk/limesurvey-auth-ldap-extended/issues) or write to sixto.martin.garcia@gmail.com. For a security problem, write by email instead of creating an issue.
