# Changelog

## 1.1.1 - LimeSurvey 6.x and 7.x - 2026-12-30

If you update from version 1.0.0, read the notes of version 1.1.0 first.

### Fixed

- Active Directory: the log only said "Invalid credentials" for every login that the server refused. Now it also says the reason: the account is disabled, has expired or is locked, the password has expired, the user must change the password... The user reads the same message as before.

### Added

- The errors of LDAP in the log have the details that the server gives.

## 1.1.0 -  LimeSurvey 6.x and 7.x - 2026-12-30

**If you customized auth_ldap_hooks.php, copy it to application/config before updating to this version.** LimeSurvey deletes the folder of the plugin when it updates it. After updating, read the "Changed" section and check the settings: some of them were not applied before.

### Security

- The username was added to the LDAP filters without escaping it. With "Automatically create user if it exists in LDAP server" on, any LDAP user could write it in another way to skip the extra filter of the users or the group restriction, to come back with a new user after their own was deactivated, or to create many users; and the login page could be used to guess the attributes of other people. Now the username is always escaped, and the user of LimeSurvey is the one with the name that LDAP returns, not with the text that was typed.
- With several base DNs, the password could be checked with one entry, and the name, email, groups and roles read from another one with the same username. Now everything comes from the entry that logged in.
- A user of LDAP whose name only differs in the accents from the one of a LimeSurvey user (jané and jane) could log in as that user. Now they are different users.
- Users with a second factor in LimeSurvey (plugin TwoFactorAdminLogin) could log in with LDAP without being asked for its code, depending on the order in which LimeSurvey loaded the two plugins. Now the code is always asked for: in the login page until LimeSurvey 7.11, and in a second page since 7.12.
- With the mode "Simple bind", the group restriction and the extra filter of the users were ignored, and everybody in the directory could log in. Now they are applied.
- LDAP could make a user superadministrator, with a role that has that permission. Now those roles are only assigned if the new setting "Allow LDAP to assign superadministrator roles" is on. The users who already have one keep it.
- A role or a group of LDAP was assigned to users who were then refused, because they were not active, had expired or were not authorized. Now nothing is changed before all the checks.
- The email of the initial administrator could be replaced with the one of the LDAP entry with the same username, and a new password is sent to that address. Now the data of the superadministrators of config.php and of the initial administrator is not updated from LDAP.
- A user with HTML in the username could be created, and LimeSurvey shows the usernames without encoding them in some pages. Now it is refused.
- The password of the search account was stored as it is and, in LimeSurvey 6, written in the settings page. Now it is stored encrypted the next time that the settings are saved, and it is not in the page.
- The names typed in the login page could write lines of their own in the log.
- The errors of the LDAP server, with the names of its entries, were shown to who was logging in. Now they are only in the log.

### Fixed

- LimeSurvey 7: the creation of users, and the groups and roles, ended in an error 500.
- The login ended in an error 500 when a group had a name of more than 20 characters, when the LDAP entry had no email or a long name, when Start-TLS failed, when the search failed, or when a hook refused the user.
- A user who got a role without the permission "Use LDAP authentication" could not log in again. Now those roles are not assigned, unless another role of the user has the permission.
- An empty name or email in LDAP deleted the one of LimeSurvey. Now only valid values are copied.
- With "Remove the groups that are not in LDAP" (or roles) on and the name of the attribute empty, the users lost all their groups. Now nothing is removed.
- "Update name and email at every login" was shown off when it was on, and saving the settings turned it off.
- LimeSurvey 6: saving the settings, or changing the authentication mode, deleted the settings that were not in the page.
- With several base DNs, one that did not exist prevented the login of everybody.
- LimeSurvey 7: "Enable logger" did nothing. Now the plugin writes tmp/runtime/plugin.log by itself.
- The log said that the user was not found when the server was down or the password of the search account was wrong.
- A server ldaps:// without a port used the port 389. Now it is 636.

### Added

- Support of LimeSurvey 7. The same package works in LimeSurvey 6 and 7.
- The attributes can be read as the user who logs in, and the new users can have a default role, as in the plugin AuthLDAP of LimeSurvey 7.12 and later.
- LimeSurvey 7.9 or later: the users added in the user management with "Use LDAP authentication" get the groups and roles of LDAP at once, and can also be added with the mode "Simple bind".
- New setting "Use only the first part of the DNs", for attributes such as memberOf.
- The hooks can be in application/config/auth_ldap_hooks.php, where an update does not delete them. The file with the original ones is now auth_ldap_hooks.dist.php.
- The settings have sections, new texts, and a warning for the ones that are dangerous or have no effect.
- The log has the groups and roles that are given and removed, and the reason of every refused login.

### Changed

- The plugin cannot be activated while the core plugin AuthLDAP is active.
- If the version of LDAP was never saved, LDAPv3 is used instead of LDAPv2.
- If two entries of the same base DN have the username, the login is refused. With several base DNs, the first one that has the user is used.
- The filter of the group restriction gets the username as it is in LDAP.
- The login page calls the method "LDAP" instead of "LDAPExtended".
- The users whose password is right but who cannot use LimeSurvey read a message that says so.

## 1.0.0 -  LimeSurvey 6.x - 2025-05-15

- First version.
