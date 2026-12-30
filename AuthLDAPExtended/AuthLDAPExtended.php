<?php
/*
 * AuthLDAPExtended Authentication plugin for LimeSurvey
 * Copyright (C) 2025-2026 Sixto Pablo Martin Garcia <sixto.martin.garcia@gmail.com>
 */

if (!defined('BASEPATH')) {
    exit('No direct script access allowed');
}

// Include the AuthLDAP plugin of LimeSurvey: it is not active, so LimeSurvey does not load it
$authLdapPath = Yii::getPathOfAlias('application.core.plugins.AuthLDAP') . '/AuthLDAP.php';
if (file_exists($authLdapPath)) {
    require_once $authLdapPath;
} else {
    throw new Exception("AuthLDAP.php not found at expected path.");
}

require_once __DIR__ . '/AuthLDAPExtendedRefusal.php';

/**
 * Works with LimeSurvey 6 and 7. Where they differ, the code looks for the function or class it needs instead of
 * comparing versions.
 */
class AuthLDAPExtended extends AuthLDAP
{
    public const HOOK_FILE = 'auth_ldap_hooks.php';
    public const HOOK_DIST_FILE = 'auth_ldap_hooks.dist.php';

    /** Plugin of LimeSurvey with the second factor (2FA) of the administration */
    public const SECOND_FACTOR_PLUGIN = 'TwoFactorAdminLogin';

    /** What the settings page shows instead of a stored password, as LimeSurvey 7.12 and later do */
    public const PASSWORD_PLACEHOLDER = 'somepassword';

    /** Sizes of the columns in the database of LimeSurvey */
    public const MAX_USERNAME = 64;
    public const MAX_FULL_NAME = 50;
    public const MAX_GROUP_NAME = 20;
    public const MAX_ROLE_NAME = 127;

    /** LDAP errors that are not about the user: server down, protocol, TLS required, busy, unavailable, timeout... */
    private const SERVICE_ERRORS = [-1, 1, 2, 3, 7, 8, 13, 51, 52, 80, 81, 82, 85, 91];
    /** Active Directory gives the same error for all of these, with "data 533" in its details */
    private const ACTIVE_DIRECTORY_REASONS = [
        '525' => 'the user does not exist',
        '52e' => 'wrong username or password',
        '530' => 'the user cannot log in at this time',
        '531' => 'the user cannot log in from this computer',
        '532' => 'the password has expired',
        '533' => 'the account is disabled',
        '701' => 'the account has expired',
        '773' => 'the user must change the password',
        '775' => 'the account is locked',
    ];

    protected static $description = 'LDAP login that also updates names and emails, and assigns user groups and roles from LDAP. Replaces the core plugin AuthLDAP.';
    protected static $name = 'LDAPExtended';

    /** @inheritdoc A value stored by an earlier version, not encrypted, still works */
    protected $encryptedSettings = ['bindpwd'];

    /**
     * Name of the method in the login page
     *
     * @return string
     */
    public static function getAuthMethodName()
    {
        return App()->getPluginManager()->isPluginActive('AuthLDAP') ? static::$name : 'LDAP';
    }

    public function beforeActivate()
    {
        parent::beforeActivate();
        if ($this->isCorePluginActive()) {
            $event = $this->getEvent();
            $event->set('success', false);
            $event->set('message', $this->gT("Deactivate the core plugin AuthLDAP first: both plugins cannot be active together."));
        }
    }

    // ------------------------------------------------------------------------------------------------- Settings

    public function getPluginSettings($getValues = true)
    {
        // LDAPv2 does not have Start-TLS, and OpenLDAP refuses it by default
        $this->settings['ldapversion']['default'] = '3';
        $settings = $this->adaptCoreSettings(parent::getPluginSettings($getValues));
        $extendedSettings = $this->getExtendedSettings();

        if (!$getValues) {
            return array_merge($settings, $extendedSettings);
        }
        foreach ($extendedSettings as $key => &$setting) {
            if (!in_array($setting['type'], ['separator', 'info'], true)) {
                $setting['current'] = $this->get($key, null, null, $setting['default'] ?? null);
            }
        }
        unset($setting);
        $settings = array_merge($settings, $extendedSettings);
        foreach ($settings as &$setting) {
            if ($setting['type'] === 'boolean') {
                // An unticked box of LimeSurvey 6 is stored empty, and the switch of LimeSurvey 7 would show no value
                $setting['current'] = empty($setting['current']) ? '0' : '1';
            }
        }
        unset($setting);
        if (!empty($settings['bindpwd']['current']) && !class_exists('LimeSurvey\PluginManager\PasswordSettingMask')) {
            $settings['bindpwd']['current'] = self::PASSWORD_PLACEHOLDER;
        }

        $warnings = $this->getSettingsWarnings();
        if ($warnings) {
            $settings = [
                'settings_warnings' => [
                    'type' => 'info',
                    'label' => $this->gT("Review these settings"),
                    'content' => '<div class="alert alert-warning" role="alert"><ul class="mb-0"><li>'
                        . implode('</li><li>', $warnings) . '</li></ul></div>',
                ]
            ] + $settings;
        }

        return $settings;
    }

    /**
     * LimeSurvey 6 gives null for the settings that the form did not show (the ones of the other mode, Start-TLS with
     * LDAPv2), and saving them deletes their values.
     *
     * @param array $settings
     */
    public function saveSettings($settings)
    {
        $definitions = $this->getPluginSettings(false);
        foreach ($settings as $name => $value) {
            $type = $definitions[$name]['type'] ?? 'string';
            if (
                in_array($type, ['separator', 'info'], true)
                || ($value === null && $type !== 'checkbox') // a box that is not ticked also comes as null
            ) {
                unset($settings[$name]);
            } elseif ($type === 'password' && $value === self::PASSWORD_PLACEHOLDER) {
                // Saved again, to encrypt the one that an earlier version stored as it was
                $settings[$name] = $this->get($name);
            }
        }

        return parent::saveSettings($settings);
    }

    /**
     * The settings of AuthLDAP, with the texts that this plugin needs.
     *
     * @param array $settings
     * @return array
     */
    private function adaptCoreSettings(array $settings)
    {
        $savesAtOnce = ' ' . $this->gT("Changing it saves the page at once.");
        $texts = [
            'ldapport' => [null, $this->gT("If it is empty, 389, or 636 with ldaps://.")],
            'ldapversion' => [null, $this->gT("Use LDAPv3 unless your server does not support it. Start-TLS needs LDAPv3.") . $savesAtOnce],
            'ldapoptreferrals' => [$this->gT("Follow referrals"), $this->gT("Turn it off for Active Directory.")],
            'ldapmode' => [
                $this->gT("Authentication mode"),
                $this->gT("Search and bind: finds the user in the directory first (recommended). Simple bind: makes the login name with the prefix, the username and the suffix.") . $savesAtOnce
            ],
            'searchuserattribute' => [$this->gT("LDAP attribute with the username"), $this->gT("E.g. uid, sAMAccountName or mail. Required with search and bind.")],
            'usersearchbase' => [
                $this->gT("Base DN of the users"),
                $this->gT("E.g. ou=people,dc=example,dc=com. Separate several with a semicolon (;): the first one that has the user is used. Required with search and bind.")
            ],
            'extrauserfilter' => [
                $this->gT("Extra filter for the users"),
                $this->gT("Optional. Only the users that match it can log in. E.g. (objectClass=person), with its outer parentheses.")
            ],
            'binddn' => [$this->gT("DN of the search account"), $this->gT("Leave it empty to search without an account (anonymous bind).")],
            'bindpwd' => [$this->gT("Password of the search account"), null],
            'readattributesasuser' => [
                $this->gT("Read the attributes as the user themselves"),
                $this->gT("Use it if only the user can read their own email, name, groups or roles in LDAP. It does not apply to the users added in the user management.")
            ],
            'autocreaterole' => [
                null,
                $this->gT("Only the roles with the permission \"Use LDAP authentication\" are listed. Not used if the LDAP attribute with the role names is filled in. A user with a role only has the permissions of the role.")
            ],
            'automaticsurveycreation' => [
                $this->gT("Allow the automatically created users to create surveys"),
                $this->gT("It has no effect for the users with a role: they only have the permissions of the role.")
            ],
            'groupsearchfilter' => [
                null,
                $this->gT("Required if the base DN for group restriction is filled in. E.g. (&(cn=limesurvey)(memberUid=\$username)) or (&(cn=limesurvey)(member=\$userdn))")
            ],
            'allowInitialUser' => [$this->gT("Allow the initial administrator to log in with LDAP"), null],
        ];
        foreach ($texts as $name => [$label, $help]) {
            if (isset($settings[$name])) {
                $settings[$name]['label'] = $label ?? $settings[$name]['label'];
                $settings[$name]['help'] = $help ?? $settings[$name]['help'] ?? null;
            }
        }

        return $settings;
    }

    /**
     * The settings that this plugin adds.
     *
     * @return array
     */
    private function getExtendedSettings()
    {
        // Boxes in LimeSurvey 6 and switches in 7, as the settings of AuthLDAP
        $yesNo = $this->settings['autocreate']['type'] ?? 'checkbox';

        $settings = [
            'extended_user_data' => ['type' => 'separator', 'title' => $this->gT("User data")],
            'auto_update_users' => [
                'type' => $yesNo,
                'label' => $this->gT("Update name and email at every login"),
                'default' => '1',
                'help' => $this->gT("Copies the full name and the email from LDAP at each login, over the changes made in LimeSurvey. Values that are empty or not valid in LDAP are not copied.")
            ],
            'extended_groups' => ['type' => 'separator', 'title' => $this->gT("User groups")],
            'groupattribute' => [
                'type' => 'string',
                'label' => $this->gT("LDAP attribute with the group names"),
                'help' => $this->gT("E.g. departmentNumber. At each login the user is added to the LimeSurvey groups with these names. Leave it empty to not use groups.")
            ],
            'names_from_dn' => [
                'type' => $yesNo,
                'label' => $this->gT("Use only the first part of the DNs"),
                'default' => '0',
                'help' => $this->gT("For attributes such as memberOf, also in the roles: cn=Sales,ou=groups,dc=example,dc=com becomes Sales. Turn it on only if two groups of the directory cannot have the same first part.")
            ],
            'auto_create_group' => [
                'type' => $yesNo,
                'label' => $this->gT("Create the groups that do not exist"),
                'default' => '0',
                'help' => $this->gT("LimeSurvey only allows 20 characters in the name of a group: longer names are ignored. The initial administrator is the owner of the new groups, and so a member of them.")
            ],
            'sync_group' => [
                'type' => $yesNo,
                'label' => $this->gT("Remove the groups that are not in LDAP"),
                'default' => '0',
                'help' => $this->gT("At each login the user is taken out of every other group, also of the ones assigned by hand in LimeSurvey. If the LDAP entry does not have the attribute, that is all of them: check its name first. The groups that the user owns are kept.")
            ],
            'extended_roles' => ['type' => 'separator', 'title' => $this->gT("User roles")],
            'roleattribute' => [
                'type' => 'string',
                'label' => $this->gT("LDAP attribute with the role names"),
                'help' => $this->gT("E.g. employeeType. At each login the user gets the LimeSurvey roles with these names. A user with a role only has the permissions of their roles, so these need the permission \"Use LDAP authentication\": without it, they are not assigned. Leave it empty to not use roles.")
            ],
            'auto_create_role' => [
                'type' => $yesNo,
                'label' => $this->gT("Create the roles that do not exist"),
                'default' => '0',
                'help' => $this->gT("The new roles only have the permission \"Use LDAP authentication\". Edit them in the user roles to add more.")
            ],
            'sync_role' => [
                'type' => $yesNo,
                'label' => $this->gT("Remove the roles that are not in LDAP"),
                'default' => '0',
                'help' => $this->gT("At each login the user loses every other role, also the ones assigned by hand in LimeSurvey. If the LDAP entry does not have the attribute, that is all of them: check its name first.")
            ],
            'allow_superadmin_role' => [
                'type' => $yesNo,
                'label' => $this->gT("Allow LDAP to assign superadministrator roles"),
                'default' => '0',
                'help' => $this->gT("While it is off, the roles with the superadministrator permission are not assigned at login. If it is on, whoever can write the LDAP attribute decides who is superadministrator.")
            ],
            'extended_diagnostics' => ['type' => 'separator', 'title' => $this->gT("Diagnostics")],
            'audit' => [
                'type' => $yesNo,
                'label' => $this->gT("Enable logger"),
                'default' => '0',
                'help' => $this->gT("Writes the logins, the errors and the changes of users, groups and roles to tmp/runtime/plugin.log. It contains usernames and email addresses.")
            ],
        ];

        // The first versions of LimeSurvey 6 cannot show the titles of the sections: the page would be an error
        Yii::import('application.extensions.SettingsWidget.SettingsWidget');
        if (!method_exists('SettingsWidget', 'renderSeparator')) {
            $settings = array_filter($settings, function ($setting) {
                return $setting['type'] !== 'separator';
            });
        }

        return $settings;
    }

    /**
     * What is wrong or dangerous in the stored settings.
     *
     * @return string[] HTML
     */
    private function getSettingsWarnings()
    {
        $warnings = [];
        if ($this->isCorePluginActive()) {
            $warnings[] = $this->gT("The core plugin AuthLDAP is active too. Deactivate it: the users who log in with it skip the settings below.");
        }
        if ($this->areHooksInPluginFolder()) {
            $warnings[] = sprintf(
                $this->gT("The file %s is in the folder of the plugin, and LimeSurvey deletes that folder when the Plugin Manager updates the plugin. Move the file to %s: the plugin uses it from there."),
                '<code>' . self::HOOK_FILE . '</code>',
                '<code>application/config/' . self::HOOK_FILE . '</code>'
            );
        }
        $server = $this->getText('server');
        if ($server === '') {
            return $warnings;
        }
        if (
            stripos($server, 'ldaps://') !== 0 && !$this->isStartTlsUsed()
            && !preg_match('~^(ldap://)?(localhost|127\.0\.0\.1|\[::1\])([:/]|$)~i', $server)
        ) {
            $warnings[] = $this->gT("The passwords travel to the LDAP server without encryption. Use ldaps:// or Start-TLS.");
        }
        if ($this->isSearchAndBind() && ($this->getText('searchuserattribute') === '' || $this->getText('usersearchbase') === '')) {
            $warnings[] = $this->gT("Nobody can log in: search and bind needs the LDAP attribute with the username and the base DN of the users.");
        }
        if (($this->getText('groupsearchbase') === '') !== ($this->getText('groupsearchfilter') === '')) {
            $warnings[] = $this->gT("The group restriction is not applied: it needs both the base DN and the filter.");
        }
        if ($this->get('sync_group') && $this->getText('groupattribute') === '') {
            $warnings[] = $this->gT("The groups are not removed while the LDAP attribute with the group names is empty.");
        }
        if ($this->get('sync_role') && $this->getText('roleattribute') === '') {
            $warnings[] = $this->gT("The roles are not removed while the LDAP attribute with the role names is empty.");
        }

        return $warnings;
    }

    /**
     * @param string $key
     * @return string Value of a text setting
     */
    private function getText($key)
    {
        $value = $this->get($key);

        return is_scalar($value) ? trim((string)$value) : '';
    }

    private function isSearchAndBind()
    {
        return $this->getText('ldapmode') === 'searchandbind';
    }

    private function getLdapVersion()
    {
        return $this->getText('ldapversion') === '2' ? 2 : 3;
    }

    private function isStartTlsUsed()
    {
        return $this->get('ldaptls') && $this->getLdapVersion() === 3 && stripos($this->getText('server'), 'ldaps://') !== 0;
    }

    private function isCorePluginActive()
    {
        return App()->getPluginManager()->isPluginActive('AuthLDAP');
    }

    // ---------------------------------------------------------------------------------------------------- Login

    public function newLoginForm()
    {
        parent::newLoginForm();
        if ($this->isSecondFactorChecked()) {
            // Until LimeSurvey 7.11, TwoFactorAdminLogin only adds its field to the login with the internal database
            $this->getEvent()->getContent($this)->addContent(CHtml::tag('span', [], CHtml::label(gT("2FA key (optional)"), 'twofactor')
                . CHtml::textField('twofactor', '', ['class' => 'form-control', 'autocomplete' => 'one-time-code'])));
        }
    }

    /**
     * LimeSurvey calls it when this is the method of the login, just before newUserSession.
     */
    public function afterLoginFormSubmit()
    {
        parent::afterLoginFormSubmit();
        $this->takeOverSecondFactor();
    }

    /**
     * The same for the API (RemoteControl)
     */
    public function remoteControlLogin()
    {
        parent::remoteControlLogin();
        $this->takeOverSecondFactor();
    }

    public function newUserSession()
    {
        // Do nothing if this user is not of this plugin
        $event = $this->getEvent();
        if ($event->get('identity')->plugin !== get_class($this)) {
            return;
        }
        /* The permission checks send beforeHasPermission to this plugin, and it would replace the current event */
        $this->unsubscribe('beforeHasPermission');

        $username = is_string($this->getUserName()) ? $this->getUserName() : '';
        try {
            $user = $this->logIn($username, $this->getPassword());
        } catch (AuthLDAPExtendedRefusal $refusal) {
            $this->audit(sprintf('Login of "%s" failed: %s', $username, $refusal->getMessage()), \CLogger::LEVEL_ERROR);
            $this->setAuthFailure($refusal->getCode(), $refusal->getUserMessage());
            return;
        }

        // If we made it here, authentication was a success and we do have a valid user
        $this->pluginManager->dispatchEvent(new PluginEvent('newUserLogin', $this));
        /* Set the username as found in LimeSurvey */
        $this->setUsername($user->users_name);
        $this->setAuthSuccess($user);
        $this->audit(sprintf('"%s" logged in', $user->users_name));
    }

    /**
     * Checks the password in LDAP, and creates or updates the user of LimeSurvey.
     *
     * @param string $username As it was typed
     * @param mixed $password
     * @return User
     * @throws AuthLDAPExtendedRefusal
     */
    private function logIn($username, $password)
    {
        if (trim($username) === '' || !mb_check_encoding($username, 'UTF-8') || preg_match('/[\x00-\x1F\x7F]/', $username)) {
            throw new AuthLDAPExtendedRefusal('the username is empty or has characters that are not allowed', self::ERROR_USERNAME_INVALID);
        }
        // An LDAP server accepts an empty password (unauthenticated bind), and PHP refuses the null bytes with an error
        if (!is_string($password) || $password === '' || strpos($password, "\0") !== false) {
            throw new AuthLDAPExtendedRefusal('the password is empty or has characters that are not allowed', self::ERROR_PASSWORD_INVALID);
        }
        $autoCreate = (bool)$this->get('autocreate', null, null, false);
        if (!$autoCreate && $this->findUser($username, false) === null) {
            throw new AuthLDAPExtendedRefusal('the user does not exist in LimeSurvey, and the automatic creation of users is off', self::ERROR_USERNAME_INVALID);
        }
        $this->loadHooks();

        $connection = $this->createConnection();
        try {
            $account = $this->isSearchAndBind()
                ? $this->searchAndBind($connection, $username, $password)
                : $this->simpleBind($connection, $username, $password);
        } finally {
            @ldap_close($connection); // all done? close connection
        }

        // From here, the user is the one that LDAP says and not the text that was typed
        $user = $this->findUser($account['name']);
        $isNew = $user === null;
        if ($isNew) {
            if (!$autoCreate) {
                throw new AuthLDAPExtendedRefusal(
                    sprintf('the name in LDAP is "%s", which is not the one of any user of LimeSurvey', $account['name']),
                    self::ERROR_USERNAME_INVALID
                );
            }
            $user = $this->createUser($account);
            if ($this->get('automaticsurveycreation', null, null, false)) {
                Permission::model()->setGlobalPermission($user->uid, 'surveys', ['create_p']);
            }
        } else {
            $this->checkUser($user);
            $data = $this->getUserData($account);
            if (!auth_ldap_hook_authorize_user($this, $account['entries'], $data, $user)) {
                throw new AuthLDAPExtendedRefusal('not authorized by auth_ldap_hook_authorize_user', self::ERROR_AUTH_METHOD_INVALID, $this->getAccountMessage());
            }
            $this->checkSecondFactor($user);
            $this->updateUser($user, $data);
            $this->assignGroups($user, $account, true);
            $this->assignRoles($user, $account, true);
        }

        return auth_ldap_hook_before_successfully_login($this, $user, !$isNew);
    }

    /**
     * Whether an existing user can log in with this plugin. The user reads the same as with a wrong password.
     *
     * @param User $user
     * @throws AuthLDAPExtendedRefusal
     */
    private function checkUser($user)
    {
        if ($user->uid == 1 && !$this->get('allowInitialUser')) {
            throw new AuthLDAPExtendedRefusal('the initial administrator is not allowed to log in with LDAP', self::ERROR_AUTH_METHOD_INVALID);
        }
        if (!Permission::model()->hasGlobalPermission('auth_ldap', 'read', $user->uid)) {
            throw new AuthLDAPExtendedRefusal('the user, or the roles of the user, do not have the permission "Use LDAP authentication"', self::ERROR_AUTH_METHOD_INVALID);
        }
        // LimeSurvey checks it too, but after this plugin has changed the user
        if (method_exists($user, 'canLogin') && !$user->canLogin()) {
            throw new AuthLDAPExtendedRefusal('the user is not active in LimeSurvey, or has expired', self::ERROR_USERNAME_INVALID);
        }
    }

    /**
     * For the users whose password is right but who cannot use LimeSurvey.
     *
     * @return string
     */
    private function getAccountMessage()
    {
        return $this->gT("Your password is correct, but your account cannot be used in LimeSurvey. Please contact your administrator.");
    }

    /**
     * Something of the configuration or the server fails, whoever the user is.
     *
     * @param string $reason
     * @param int $code
     * @return AuthLDAPExtendedRefusal
     */
    private function getServiceRefusal($reason, $code = self::ERROR_LDAP_CONNECTION)
    {
        return new AuthLDAPExtendedRefusal($reason, $code, $this->gT("The login service is not available at the moment. Please try again later or contact your administrator."));
    }

    // -------------------------------------------------------------------------------------------- Second factor

    /**
     * Until LimeSurvey 7.11, TwoFactorAdminLogin checks the code in newUserSession, before or after this plugin
     * depending on the order in which they load. Before, it does not know the user yet and asks for nothing. To not
     * depend on that order, this plugin takes it out of that event and calls it. Since LimeSurvey 7.12 it is
     * LimeSurvey who asks for the code, later.
     */
    private function takeOverSecondFactor()
    {
        if ($this->isSecondFactorChecked()) {
            App()->getPluginManager()->unsubscribe($this->getSecondFactorPlugin(), 'newUserSession');
        }
    }

    /**
     * Whether it is this plugin who has to check the second factor.
     *
     * @return bool
     */
    private function isSecondFactorChecked()
    {
        return !property_exists('LSUserIdentity', 'secondFactorSupported') && $this->getSecondFactorPlugin() !== null;
    }

    /**
     * @return object|null null if it is not active
     */
    private function getSecondFactorPlugin()
    {
        // Without an id, it only gives plugins that are loaded, and LimeSurvey only loads the active ones
        return App()->getPluginManager()->loadPlugin(self::SECOND_FACTOR_PLUGIN);
    }

    /**
     * Checks with TwoFactorAdminLogin the code that came with the password, if the user has a key.
     *
     * @param User $user
     * @throws AuthLDAPExtendedRefusal
     */
    private function checkSecondFactor($user)
    {
        // TFAUserKey is the model of TwoFactorAdminLogin: the name of its table is not the same in every version
        if (!$this->isSecondFactorChecked() || TFAUserKey::model()->findByPk($user->uid) === null) {
            return;
        }
        // TwoFactorAdminLogin asks for nothing with a one-time password, and here nobody checked one
        if (App()->getRequest()->getParam('onepass') !== null) {
            throw new AuthLDAPExtendedRefusal('one-time passwords are not accepted here', self::ERROR_UNKNOWN_IDENTITY, gT("Incorrect 2FA key"));
        }
        $event = $this->getEvent();
        $event->get('identity')->id = $user->uid;
        $event->set('result', null);
        $this->getSecondFactorPlugin()->setEvent($event)->newUserSession();
        $result = $event->get('result');
        if ($result instanceof LSAuthResult && !$result->isValid()) {
            throw new AuthLDAPExtendedRefusal('the key of the second factor is wrong or missing', self::ERROR_UNKNOWN_IDENTITY, (string)$result->getMessage());
        }
    }

    // ----------------------------------------------------------------------------------------------------- LDAP

    /**
     * Finds the entry of the user with the search account, and checks the password with the DN found.
     *
     * @param resource|LDAP\Connection $connection
     * @param string $username
     * @param string $password
     * @return array See getAccount()
     * @throws AuthLDAPExtendedRefusal
     */
    private function searchAndBind($connection, $username, $password)
    {
        $this->bindSearchAccount($connection);
        $account = $this->findAccount($connection, $username);
        if ($account === null) {
            throw new AuthLDAPExtendedRefusal('no entry found in LDAP', self::ERROR_USERNAME_INVALID);
        }
        // The user may not be allowed to read the groups, so the search account does it. Who types a wrong password
        // must not know the result
        $isInGroup = $this->isInAllowedGroup($connection, $account);
        $this->bindUser($connection, $account['dn'], $password);
        if (!$isInGroup) {
            throw $this->getGroupRefusal();
        }
        if ($this->get('readattributesasuser', null, null, false)) {
            $entries = $this->search($connection, $account['dn'], '(objectClass=*)', true);
            if ($entries) {
                $account['entries'] = $entries;
            }
        }

        return $account;
    }

    /**
     * Checks the password with a login name made of the prefix, the username and the suffix, and then reads the entry
     * as the user.
     *
     * @param resource|LDAP\Connection $connection
     * @param string $username
     * @param string $password
     * @return array See getAccount()
     * @throws AuthLDAPExtendedRefusal
     */
    private function simpleBind($connection, $username, $password)
    {
        $prefix = (string)$this->get('userprefix');
        $suffix = (string)$this->get('domainsuffix');
        // "uid=" makes a DN. In DOMAIN\username or username@domain nothing has to be escaped
        $isDn = preg_match('/([^=,+]+)=\s*$/', $prefix, $matches) === 1;
        $loginName = $prefix . ($isDn ? ldap_escape($username, '', LDAP_ESCAPE_DN) : $username) . $suffix;
        $this->bindUser($connection, $loginName, $password);

        $account = null;
        $extraFilter = $this->getText('extrauserfilter');
        if ($isDn) {
            $rdnAttribute = trim($matches[1]);
            $entries = $this->search($connection, $loginName, $extraFilter !== '' ? $extraFilter : '(objectClass=*)', true, $rdnAttribute);
            $account = $entries ? $this->getAccount($entries, $rdnAttribute, $username) : null;
        }
        if ($account === null && $this->getText('searchuserattribute') !== '' && $this->getText('usersearchbase') !== '') {
            $account = $this->findAccount($connection, $username);
        }
        if ($account === null) {
            if ($extraFilter !== '') {
                throw new AuthLDAPExtendedRefusal('the entry of the user cannot be read or does not match the extra filter', self::ERROR_USERNAME_INVALID, $this->getAccountMessage());
            }
            $this->audit(sprintf('The entry of "%s" could not be read: the name, email, groups and roles are not updated', $username), \CLogger::LEVEL_WARNING);
            $account = ['name' => trim($username), 'dn' => $isDn ? $loginName : null, 'entries' => []];
        }
        if (!$this->isInAllowedGroup($connection, $account)) {
            throw $this->getGroupRefusal();
        }

        return $account;
    }

    private function getGroupRefusal()
    {
        return new AuthLDAPExtendedRefusal('not authorized by the group restriction', self::ERROR_USERNAME_INVALID, $this->getAccountMessage());
    }

    /**
     * @param resource|LDAP\Connection $connection
     * @throws AuthLDAPExtendedRefusal
     */
    private function bindSearchAccount($connection)
    {
        $dn = $this->getText('binddn');
        // There may be no account defined to do the LDAP search: let's use anonymous bind instead
        $isBound = $dn === '' ? @ldap_bind($connection) : @ldap_bind($connection, $dn, (string)$this->get('bindpwd'));
        if (!$isBound) {
            throw $this->getServiceRefusal(
                sprintf('the search account could not connect to %s. LDAP error: %s', $this->getText('server'), $this->getLdapError($connection)),
                self::ERROR_LDAP_NO_BIND
            );
        }
    }

    /**
     * @param resource|LDAP\Connection $connection
     * @param string $loginName
     * @param string $password
     * @throws AuthLDAPExtendedRefusal
     */
    private function bindUser($connection, $loginName, $password)
    {
        if (@ldap_bind($connection, $loginName, $password)) {
            return;
        }
        $reason = sprintf('the server refused %s. LDAP error: %s', $loginName, $this->getLdapError($connection));
        if (in_array(ldap_errno($connection), self::SERVICE_ERRORS, true)) {
            throw $this->getServiceRefusal($reason, self::ERROR_LDAP_NO_BIND);
        }
        // The same text as with an unknown user, to not tell which users exist
        throw new AuthLDAPExtendedRefusal($reason, self::ERROR_PASSWORD_INVALID);
    }

    /**
     * Looks for the username in each search base, in order. The first one that has it is used.
     *
     * @param resource|LDAP\Connection $connection
     * @param string $username
     * @return array|null See getAccount()
     * @throws AuthLDAPExtendedRefusal
     */
    private function findAccount($connection, $username)
    {
        $attribute = $this->getText('searchuserattribute');
        $bases = array_filter(array_map('trim', explode(';', $this->getText('usersearchbase'))), 'strlen');
        if ($attribute === '' || !$bases) {
            throw $this->getServiceRefusal('the LDAP attribute with the username or the base DN of the users is empty in the settings');
        }
        $filter = sprintf('(%s=%s)', $attribute, ldap_escape($username, '', LDAP_ESCAPE_FILTER));
        if ($this->getText('extrauserfilter') !== '') {
            $filter = '(&' . $filter . $this->getText('extrauserfilter') . ')';
        }
        $hasError = false;
        foreach ($bases as $base) {
            $entries = $this->search($connection, $base, $filter, false, $attribute);
            if ($entries === null) {
                $hasError = true;
            } elseif ($entries['count'] > 1) {
                throw new AuthLDAPExtendedRefusal(sprintf('%d entries found with %s in %s', $entries['count'], $filter, $base), self::ERROR_USERNAME_INVALID);
            } elseif ($entries['count'] === 1) {
                return $this->getAccount($entries, $attribute, $username);
            }
        }
        if ($hasError) {
            throw $this->getServiceRefusal('no entry found, and the search failed in some base DN');
        }

        return null;
    }

    /**
     * @param array $entries Answer of ldap_get_entries() with one entry
     * @param string $attribute The one that has the username
     * @param string $username As it was typed
     * @return array 'name' is the username, 'dn' the DN or null, and 'entries' is empty if the entry could not be read
     */
    private function getAccount(array $entries, $attribute, $username)
    {
        $names = $this->getValues($entries, $attribute);
        $name = $names[0] ?? trim($username);
        foreach ($names as $value) {
            if ($this->isSameName($value, $username)) {
                $name = $value;
                break;
            }
        }

        return ['name' => $name, 'dn' => $entries[0]['dn'], 'entries' => $entries];
    }

    /**
     * @param resource|LDAP\Connection $connection
     * @param array $account See getAccount()
     * @return bool
     * @throws AuthLDAPExtendedRefusal
     */
    private function isInAllowedGroup($connection, array $account)
    {
        $base = $this->getText('groupsearchbase');
        $filter = $this->getText('groupsearchfilter');
        if ($base === '' || $filter === '') {
            return true;
        }
        if ($account['dn'] === null && strpos($filter, '$userdn') !== false) {
            throw $this->getServiceRefusal('the group restriction needs the DN of the user, and it is not known: fill in the LDAP attribute with the username and the base DN of the users');
        }
        $filter = strtr($filter, [
            '$username' => ldap_escape($account['name'], '', LDAP_ESCAPE_FILTER),
            '$userdn' => ldap_escape((string)$account['dn'], '', LDAP_ESCAPE_FILTER),
        ]);
        $entries = $this->search($connection, $base, $filter, false, 'cn');
        if ($entries === null) {
            throw $this->getServiceRefusal('the search of the group restriction failed');
        }

        return $entries['count'] > 0;
    }

    /**
     * @param resource|LDAP\Connection $connection
     * @param string $base
     * @param string $filter
     * @param bool $onlyBase Read the entry $base instead of searching under it
     * @param string $attribute To read, with the ones of the user data
     * @return array|null Answer of ldap_get_entries(). null if the search failed or, with $onlyBase, there is no entry
     */
    private function search($connection, $base, $filter, $onlyBase, $attribute = '')
    {
        $attributes = array_values(array_unique(array_filter([
            $attribute,
            $this->getText('mailattribute'),
            $this->getText('fullnameattribute'),
            $this->getText('groupattribute'),
            $this->getText('roleattribute'),
        ], 'strlen')));
        $result = $onlyBase
            ? @ldap_read($connection, $base, $filter, $attributes)
            : @ldap_search($connection, $base, $filter, $attributes);
        $entries = $result === false ? false : @ldap_get_entries($connection, $result);
        if ($entries === false) {
            $this->audit(sprintf('LDAP search failed in "%s" with %s. LDAP error: %s', $base, $filter, $this->getLdapError($connection)), \CLogger::LEVEL_ERROR);
            return null;
        }

        return $onlyBase && $entries['count'] !== 1 ? null : $entries;
    }

    /**
     * @param array $entries Answer of ldap_get_entries()
     * @param string $attribute
     * @return string[] Values of the attribute in the first entry, without the empty ones
     */
    private function getValues(array $entries, $attribute)
    {
        $values = $entries[0][strtolower($attribute)] ?? [];
        if ($attribute === '' || !is_array($values)) {
            return [];
        }
        unset($values['count']);
        $values = array_filter($values, function ($value) {
            return mb_check_encoding($value, 'UTF-8');
        });

        return array_values(array_filter(array_map('trim', $values), 'strlen'));
    }

    /**
     * @param resource|LDAP\Connection $connection
     * @return string
     */
    private function getLdapError($connection)
    {
        $error = sprintf('%s (%d)', ldap_error($connection), ldap_errno($connection));
        $details = '';
        @ldap_get_option($connection, LDAP_OPT_DIAGNOSTIC_MESSAGE, $details);
        $details = trim((string)$details, "\0..\x20");
        if (preg_match('/\bdata ([0-9a-f]+)\b/i', $details, $matches) && isset(self::ACTIVE_DIRECTORY_REASONS[strtolower($matches[1])])) {
            $error .= ', ' . self::ACTIVE_DIRECTORY_REASONS[strtolower($matches[1])];
        }

        return $details === '' ? $error : $error . '. Details: ' . $details;
    }

    /**
     * Create LDAP connection and return it
     *
     * @return resource|LDAP\Connection
     * @throws AuthLDAPExtendedRefusal
     */
    private function createConnection()
    {
        $server = $this->getText('server');
        if (strpos($server, 'ldaps://') === false && strpos($server, 'ldap://') === false) {
            $server = 'ldap://' . $server;
        }
        $port = (int)$this->getText('ldapport') ?: (stripos($server, 'ldaps://') === 0 ? 636 : 389);
        // LDAP connect does not connect, but just checks the URI
        // A real connection is only created on the first following ldap_* command
        $connection = @ldap_connect($server . ':' . $port);
        if ($connection === false) {
            throw $this->getServiceRefusal('the LDAP server of the settings is not a valid address');
        }
        if (!ldap_set_option($connection, LDAP_OPT_PROTOCOL_VERSION, $this->getLdapVersion())) {
            throw $this->getServiceRefusal('the version of LDAP could not be set');
        }
        ldap_set_option($connection, LDAP_OPT_REFERRALS, $this->get('ldapoptreferrals') ? 1 : 0);

        // You can use either SSL (ldaps) or TLS - both does not work
        if ($this->isStartTlsUsed() && !@ldap_start_tls($connection)) {
            $error = $this->getLdapError($connection); // the connection cannot be used after closing it
            @ldap_unbind($connection);
            throw $this->getServiceRefusal(sprintf('Start-TLS failed with %s. LDAP error: %s', $server, $error));
        }

        return $connection;
    }

    // ---------------------------------------------------------------------------------------------------- Users

    /**
     * Finds a user by its name without regard to case, as LDAP does.
     *
     * @param string $name
     * @param bool $isStrict The database may also find other names, as "jane" for "jané", and even for the user of
     *                       another person: they are only given if this is false
     * @return User|null
     */
    private function findUser($name, $isStrict = true)
    {
        $criteria = new CDbCriteria();
        $criteria->addCondition('LOWER(users_name) = LOWER(:users_name)');
        $criteria->params[':users_name'] = trim($name);
        $criteria->order = 'uid ASC';
        $users = User::model()->findAll($criteria);

        return $this->pickByName($users, 'users_name', trim($name)) ?? ($isStrict ? null : ($users[0] ?? null));
    }

    /**
     * @param CActiveRecord[] $records
     * @param string $attribute
     * @param string $name
     * @return CActiveRecord|null The one with exactly that name or, without regard to case, the first one
     */
    private function pickByName(array $records, $attribute, $name)
    {
        $found = null;
        foreach ($records as $record) {
            if ($record->$attribute === $name) {
                return $record;
            }
            if ($found === null && $this->isSameName($record->$attribute, $name)) {
                $found = $record;
            }
        }

        return $found;
    }

    private function isSameName($name, $otherName)
    {
        return mb_strtolower(trim((string)$name), 'UTF-8') === mb_strtolower(trim((string)$otherName), 'UTF-8');
    }

    /**
     * @param array $account See getAccount()
     * @return array 'user', 'name' and 'mail'
     */
    private function getUserData(array $account)
    {
        $data = [
            'user' => $account['name'],
            'name' => flattenText($this->getValues($account['entries'], $this->getText('fullnameattribute'))[0] ?? ''),
            'mail' => flattenText($this->getValues($account['entries'], $this->getText('mailattribute'))[0] ?? ''),
        ];
        if ($account['entries']) {
            $data = array_merge($data, (array)auth_ldap_hook_modify_userdata($this, $account['entries'], $data));
        }
        $data['user'] = $account['name'];
        $data['name'] = mb_substr(trim((string)$data['name']), 0, self::MAX_FULL_NAME, 'UTF-8');
        $data['mail'] = trim((string)$data['mail']);

        return $data;
    }

    /**
     * Create an LDAP user, in the user management of LimeSurvey 7
     *
     * @return void
     */
    public function createNewUser()
    {
        $event = $this->getEvent();
        $form = (array)$event->get('preCollectedUserArray', []);
        // Do nothing if the user to be added is not LDAP type
        if (($form['user_type'] ?? App()->getRequest()->getPost('user_type')) !== 'LDAP') {
            return;
        }
        if ($event->get('newUserID') && (int)$event->get('errorCode') === self::ERROR_NONE) {
            return; // the core plugin AuthLDAP is active too, and has created it
        }
        $username = trim((string)($form['users_name'] ?? App()->getRequest()->getPost('new_user')));
        try {
            $user = $this->createUserFromForm($username, $form);
        } catch (AuthLDAPExtendedRefusal $refusal) {
            $this->audit(sprintf('The user "%s" was not created: %s', $username, $refusal->getMessage()), \CLogger::LEVEL_ERROR);
            $event->set('errorCode', $refusal->getCode());
            $event->set('errorMessageTitle', gT("Failed to add user"));
            $event->set('errorMessageBody', CHtml::encode(ucfirst($refusal->getMessage())));
            return;
        }
        $event->set('newUserID', $user->uid);
        $event->set('newPassword', $form['password'] ?? '');
        $event->set('newEmail', $user->email);
        $event->set('newFullName', $user->full_name);
        $event->set('errorCode', self::ERROR_NONE);
    }

    /**
     * @param string $username
     * @param array $form What the administrator filled in
     * @return User
     * @throws AuthLDAPExtendedRefusal
     */
    private function createUserFromForm($username, array $form)
    {
        if ($this->findUser($username, false) !== null) {
            throw new AuthLDAPExtendedRefusal(gT("A user with this username already exists.", 'unescaped'), self::ERROR_ALREADY_EXISTING_USER);
        }
        $this->loadHooks();
        $account = ['name' => $username, 'dn' => null, 'entries' => []];
        if ($this->isSearchAndBind()) {
            $connection = $this->createConnection();
            try {
                $this->bindSearchAccount($connection);
                $account = $this->findAccount($connection, $username);
            } finally {
                @ldap_close($connection);
            }
            if ($account === null) {
                throw new AuthLDAPExtendedRefusal(gT("Username not found in LDAP server", 'unescaped'), self::ERROR_LDAP_NO_SEARCH_RESULT);
            }
        } elseif (empty($form['email'])) {
            throw new AuthLDAPExtendedRefusal(
                $this->gT("With simple bind, LDAP can only be read with the password of the user. Fill in the email address of the user.", 'unescaped'),
                self::ERROR_LDAP_NO_EMAIL
            );
        }

        return $this->createUser($account, $form);
    }

    /**
     * Creates the user of LimeSurvey of an LDAP account, with its groups and roles.
     *
     * @param array $account See getAccount()
     * @param array $form What the administrator filled in: it goes before the data of LDAP
     * @return User
     * @throws AuthLDAPExtendedRefusal
     */
    private function createUser(array $account, array $form = [])
    {
        $data = $this->getUserData($account);
        if (!empty($form['full_name'])) {
            $data['name'] = mb_substr(flattenText($form['full_name']), 0, self::MAX_FULL_NAME, 'UTF-8');
        }
        if (!empty($form['email'])) {
            $data['mail'] = flattenText($form['email']);
        }

        // LimeSurvey prints the usernames as they are in some pages
        if ($data['user'] !== flattenText($data['user']) || mb_strlen($data['user'], 'UTF-8') > self::MAX_USERNAME) {
            throw new AuthLDAPExtendedRefusal('the username has HTML or more than 64 characters', self::ERROR_USERNAME_INVALID, $this->getAccountMessage());
        }
        if (!LimeMailer::validateAddress($data['mail'])) {
            throw new AuthLDAPExtendedRefusal(
                sprintf('the email address is not valid: "%s"', $data['mail']),
                self::ERROR_INVALID_EMAIL,
                $this->getAccountMessage() . ' ' . $this->gT("Reason: your LDAP entry has no valid email address.")
            );
        }
        if (!auth_ldap_hook_authorize_user_creation($this, $account['entries'], $data)) {
            throw new AuthLDAPExtendedRefusal('not authorized by auth_ldap_hook_authorize_user_creation', self::ERROR_NOT_ADDED, $this->getAccountMessage());
        }

        // If user is being auto created we set parent ID to 1 (admin user)
        $parentId = Yii::app()->session['loginID'] ?? 1;
        $password = empty($form['password']) ? createPassword() : (string)$form['password'];
        $expires = empty($form['expires']) ? null : $form['expires'];
        $status = empty($form['status']) ? true : $form['status'];
        $result = User::insertUser($data['user'], $password, $data['name'], $parentId, $data['mail'], $expires, $status);
        // If it fails, it is false in LimeSurvey 6 and the User with its errors in LimeSurvey 7
        $user = is_numeric($result) ? User::model()->findByPk($result) : null;
        if ($user === null) {
            $errors = $result instanceof User ? array_merge(...array_values($result->getErrors() ?: [[]])) : [];
            throw new AuthLDAPExtendedRefusal(
                'LimeSurvey refused to create the user: '
                    . ($errors ? implode(' ', $errors) : 'the username may be the one of another user'),
                self::ERROR_ALREADY_EXISTING_USER,
                $this->getAccountMessage()
            );
        }
        Permission::model()->setGlobalPermission($user->uid, 'auth_ldap');
        $this->audit(sprintf('User created: %s | %s | %s', $user->users_name, $user->email, $user->full_name));

        $this->assignGroups($user, $account, false);
        if ($this->getText('roleattribute') === '' && $this->getText('autocreaterole') !== '') {
            $this->assignDefaultRole($user);
        }
        $this->assignRoles($user, $account, false);

        return $user;
    }

    /**
     * Copies the name and the email from LDAP. A value that LDAP does not have, or is not valid, is not copied.
     *
     * @param User $user
     * @param array $data See getUserData()
     */
    private function updateUser($user, array $data)
    {
        if (!$this->get('auto_update_users', null, null, true)) {
            return;
        }
        if (Permission::isForcedSuperAdmin($user->uid)) {
            // These can always log in with the internal database, and their email is where a new password is sent
            return;
        }
        $changes = [];
        if ($data['name'] !== '' && $data['name'] !== $user->full_name) {
            $changes['full_name'] = $data['name'];
        }
        if ($data['mail'] !== '' && $data['mail'] !== $user->email) {
            $oldEmail = $user->email;
            $user->email = $data['mail'];
            // LimeSurvey 7 does not allow two users with the same email
            if (LimeMailer::validateAddress($data['mail']) && $user->validate(['email'])) {
                $changes['email'] = $data['mail'];
            } else {
                $this->audit(sprintf('The email of "%s" was not updated to "%s": %s', $user->users_name, $data['mail'], $user->getError('email') ?: 'it is not valid'), \CLogger::LEVEL_WARNING);
                $user->clearErrors();
            }
            $user->email = $oldEmail;
        }
        if (!$changes) {
            return;
        }
        $this->tryToSave(sprintf('update "%s"', $user->users_name), function () use ($user, $changes) {
            $user->saveAttributes($changes);
            $this->audit(sprintf('User updated: %s | %s | %s', $user->users_name, $user->email, $user->full_name));
        });
    }

    // ----------------------------------------------------------------------------------------- Groups and roles

    /**
     * Adds the user to the groups of LDAP and, if it is set so, removes the user from the others.
     *
     * @param User $user
     * @param array $account See getAccount()
     * @param bool $updating false if the user has just been created
     */
    private function assignGroups($user, array $account, $updating)
    {
        $names = $this->getNames($account, 'groupattribute');
        $wanted = [];
        $extended = $this->cleanNames(auth_ldap_hook_extend_groups($this, $names ?? [], $user, $updating));
        if ($names === null && !$extended) {
            return; // nobody says which groups the user has
        }
        foreach ($extended as $name) {
            $group = $this->findByName(UserGroup::model(), $name);
            if ($group === null && $this->get('auto_create_group', null, null, false)) {
                $group = $this->addGroup($name);
            }
            if ($group !== null) {
                $wanted[$group->ugid] = $group;
            }
        }

        $current = [];
        foreach (UserInGroup::model()->findAllByAttributes(['uid' => $user->uid]) as $membership) {
            $current[$membership->ugid] = $membership;
        }
        foreach (array_diff_key($wanted, $current) as $group) {
            $this->tryToSave(sprintf('add "%s" to the group "%s"', $user->users_name, $group->name), function () use ($group, $user) {
                $this->addMember($group->ugid, $user->uid);
                $this->audit(sprintf('"%s" added to the group "%s"', $user->users_name, $group->name));
            });
        }
        if (!$updating || !$this->get('sync_group', null, null, false)) {
            return;
        }
        foreach (array_diff_key($current, $wanted) as $groupId => $membership) {
            $group = UserGroup::model()->findByPk($groupId);
            if ($group === null || $group->owner_id == $user->uid) {
                continue; // the owner of a group is always one of its members
            }
            $this->tryToSave(sprintf('remove "%s" from the group "%s"', $user->users_name, $group->name), function () use ($group, $user) {
                UserInGroup::model()->deleteByPk(['ugid' => $group->ugid, 'uid' => $user->uid]);
                $this->audit(sprintf('"%s" removed from the group "%s"', $user->users_name, $group->name));
            });
        }
    }

    /**
     * Gives the user the roles of LDAP and, if it is set so, removes the others.
     *
     * A user with a role only has the permissions of their roles. So the roles are not touched if they would hide the
     * ones of a superadministrator, and they are not assigned if none of them lets the user log in with LDAP again.
     *
     * @param User $user
     * @param array $account See getAccount()
     * @param bool $updating false if the user has just been created
     */
    private function assignRoles($user, array $account, $updating)
    {
        $names = $this->getNames($account, 'roleattribute');
        $extended = $this->cleanNames(auth_ldap_hook_extend_roles($this, $names ?? [], $user, $updating));
        if ($names === null && !$extended) {
            return; // nobody says which roles the user has
        }
        if (Permission::isForcedSuperAdmin($user->uid) || $this->hasOwnPermission($user, 'superadmin')) {
            if ($extended) {
                $this->audit(sprintf('The roles of "%s" are not changed: a role would hide the superadministrator permission of the user', $user->users_name), \CLogger::LEVEL_WARNING);
            }
            return;
        }

        $current = [];
        foreach (UserInPermissionrole::model()->findAllByAttributes(['uid' => $user->uid]) as $userRole) {
            $role = Permissiontemplates::model()->findByPk($userRole->ptid);
            if ($role !== null) {
                $current[$role->ptid] = $role;
            }
        }
        $wanted = [];
        foreach ($extended as $name) {
            $role = $this->findByName(Permissiontemplates::model(), $name);
            if ($role === null && $this->get('auto_create_role', null, null, false)) {
                $role = $this->addRole($name);
            }
            if ($role === null) {
                continue;
            }
            if (!isset($current[$role->ptid]) && $this->isSuperadminRole($role) && !$this->get('allow_superadmin_role', null, null, false)) {
                $this->audit(sprintf('Role "%s" not assigned to "%s": it has the superadministrator permission, and the settings do not allow it', $role->name, $user->users_name), \CLogger::LEVEL_WARNING);
                continue;
            }
            $wanted[$role->ptid] = $role;
        }

        $kept = $current;
        if ($updating && $this->get('sync_role', null, null, false)) {
            $kept = array_filter($current, function ($role) use ($wanted, $user) {
                return isset($wanted[$role->ptid]) || $role->created_by == $user->uid;
            });
        }
        $final = $kept + $wanted;
        if ($final && !array_filter($final, [$this, 'isLdapRole'])) {
            $this->audit(sprintf(
                'Roles not assigned to "%s": none of them (%s) has the permission "Use LDAP authentication", and the user could not log in again',
                $user->users_name,
                implode(', ', array_column($final, 'name'))
            ), \CLogger::LEVEL_WARNING);
            $final = $kept === $current ? $current : [];
        }

        foreach (array_diff_key($final, $current) as $role) {
            $this->tryToSave(sprintf('give the role "%s" to "%s"', $role->name, $user->users_name), function () use ($role, $user) {
                $role->applyToUser((int)$user->uid);
                $this->audit(sprintf('Role "%s" given to "%s"', $role->name, $user->users_name));
            });
        }
        foreach (array_diff_key($current, $final) as $role) {
            $this->tryToSave(sprintf('remove the role "%s" from "%s"', $role->name, $user->users_name), function () use ($role, $user) {
                UserInPermissionrole::model()->deleteByPk(['ptid' => $role->ptid, 'uid' => $user->uid]);
                $this->audit(sprintf('Role "%s" removed from "%s"', $role->name, $user->users_name));
            });
        }
        if ($current && !$final && !$this->hasOwnPermission($user, 'auth_ldap')) {
            $this->audit(sprintf('"%s" has no role left, nor the permission "Use LDAP authentication": the next login will be refused', $user->users_name), \CLogger::LEVEL_WARNING);
        }
    }

    /**
     * Role of the setting "Role assigned to automatically created users", which AuthLDAP has since LimeSurvey 7.12.
     *
     * @param User $user
     */
    private function assignDefaultRole($user)
    {
        $role = Permissiontemplates::model()->findByPk((int)$this->getText('autocreaterole'));
        if ($role === null || !$this->isLdapRole($role)) {
            $this->audit(sprintf('No role was given to "%s": the one of the settings does not exist or does not have the permission "Use LDAP authentication"', $user->users_name), \CLogger::LEVEL_WARNING);
            return;
        }
        $this->tryToSave(sprintf('give the role "%s" to "%s"', $role->name, $user->users_name), function () use ($role, $user) {
            $role->applyToUser((int)$user->uid);
            $this->audit(sprintf('Role "%s" given to "%s"', $role->name, $user->users_name));
        });
    }

    /**
     * @param array $account See getAccount()
     * @param string $setting The one with the name of the attribute
     * @return string[]|null null if it is not known: there is no attribute in the settings or the entry could not be read
     */
    private function getNames(array $account, $setting)
    {
        $attribute = $this->getText($setting);
        if ($attribute === '' || !$account['entries']) {
            return null;
        }
        $names = $this->getValues($account['entries'], $attribute);
        if ($this->get('names_from_dn', null, null, false)) {
            $names = array_map([$this, 'getFirstPart'], $names);
        }

        return $this->cleanNames($names);
    }

    /**
     * @param string $value "cn=Sales,ou=groups,dc=example,dc=com"
     * @return string "Sales". What is not a DN stays as it is
     */
    private function getFirstPart($value)
    {
        $parts = @ldap_explode_dn($value, 1);
        if (!is_array($parts) || !isset($parts[0])) {
            return $value;
        }

        // It gives the characters that are not ASCII as \C3\B1
        return preg_replace_callback('/\\\\([0-9A-Fa-f]{2})/', function ($matches) {
            return chr(hexdec($matches[1]));
        }, $parts[0]);
    }

    /**
     * @param mixed $names
     * @return string[]
     */
    private function cleanNames($names)
    {
        $names = array_map(function ($name) {
            return flattenText((string)$name);
        }, array_filter((array)$names, 'is_scalar'));

        return array_values(array_unique(array_filter($names, 'strlen')));
    }

    /**
     * Finds a group or a role by its name without regard to case. The database may also take "éditors" for "Editors".
     *
     * @param CActiveRecord $model
     * @param string $name
     * @return CActiveRecord|null
     */
    private function findByName($model, $name)
    {
        $criteria = new CDbCriteria();
        $criteria->addCondition('LOWER(name) = LOWER(:name)');
        $criteria->params[':name'] = $name;

        return $this->pickByName($model->findAll($criteria), 'name', $name);
    }

    /**
     * @param string $name
     * @return UserGroup|null
     */
    private function addGroup($name)
    {
        if (mb_strlen($name, 'UTF-8') > self::MAX_GROUP_NAME) {
            $this->audit(sprintf('Group not created, its name has more than %d characters: %s', self::MAX_GROUP_NAME, $name), \CLogger::LEVEL_WARNING);
            return null;
        }
        $group = new UserGroup();
        $group->name = $name;
        $group->description = "Created by LDAP Plugin";
        $group->owner_id = 1;
        $isSaved = $this->tryToSave(sprintf('create the group "%s"', $name), function () use ($group) {
            if (!$group->save()) {
                throw new Exception(implode(' ', array_merge(...array_values($group->getErrors()))));
            }
            $this->addMember($group->ugid, $group->owner_id); // LimeSurvey expects the owner to be a member
            $this->audit(sprintf('Group created: %s', $group->name));
        });

        // Another login may have created it at the same time
        return $isSaved ? $group : $this->findByName(UserGroup::model(), $name);
    }

    private function addMember($groupId, $userId)
    {
        $membership = new UserInGroup();
        $membership->ugid = $groupId;
        $membership->uid = $userId;
        if (!$membership->save()) {
            throw new Exception('the member could not be saved');
        }
    }

    /**
     * @param string $name
     * @return Permissiontemplates|null
     */
    private function addRole($name)
    {
        if (mb_strlen($name, 'UTF-8') > self::MAX_ROLE_NAME) {
            $this->audit(sprintf('Role not created, its name has more than %d characters: %s', self::MAX_ROLE_NAME, $name), \CLogger::LEVEL_WARNING);
            return null;
        }
        $role = new Permissiontemplates();
        $role->name = $name;
        $role->description = "Created by LDAP Plugin";
        $role->created_at = date('Y-m-d H:i:s');
        $role->renewed_last = date('Y-m-d H:i:s');
        $role->created_by = 1;
        $isSaved = $this->tryToSave(sprintf('create the role "%s"', $name), function () use ($role) {
            if (!$role->save()) {
                throw new Exception(implode(' ', array_merge(...array_values($role->getErrors()))));
            }
            // Assign LDAP permission to the role
            $permission = new Permission();
            $permission->entity = 'role';
            $permission->entity_id = $role->ptid;
            $permission->uid = 0;
            $permission->permission = 'auth_ldap';
            $permission->read_p = 1;
            $permission->save();
            $this->audit(sprintf('Role created: %s', $role->name));
        });

        // Another login may have created it at the same time
        return $isSaved ? $role : $this->findByName(Permissiontemplates::model(), $name);
    }

    /**
     * Whether a user who only has this role can log in with LDAP.
     *
     * @param Permissiontemplates $role
     * @return bool
     */
    private function isLdapRole($role)
    {
        if (Permission::model()->roleHasPermission($role->ptid, 'auth_ldap')) {
            return true;
        }

        // In the first versions of LimeSurvey 6, the superadministrator permission of a role does not include the others
        return method_exists('Permission', 'getPermissionByRoles')
            && Permission::model()->roleHasPermission($role->ptid, 'superadmin');
    }

    private function isSuperadminRole($role)
    {
        return Permission::model()->roleHasPermission($role->ptid, 'superadmin', 'read')
            || Permission::model()->roleHasPermission($role->ptid, 'superadmin', 'create');
    }

    /**
     * Whether the user has a global permission directly, not from a role.
     */
    private function hasOwnPermission($user, $permission)
    {
        return Permission::model()->findByAttributes([
            'entity' => 'global', 'entity_id' => 0, 'uid' => $user->uid, 'permission' => $permission, 'read_p' => 1
        ]) !== null;
    }

    /**
     * The data of the user, the groups and the roles must not stop a login: the errors only go to the log.
     *
     * @param string $action What was being done, for the log
     * @param callable $save
     * @return bool
     */
    private function tryToSave($action, callable $save)
    {
        try {
            $save();
        } catch (Exception $exception) {
            $this->audit(sprintf('Could not %s: %s', $action, $exception->getMessage()), \CLogger::LEVEL_ERROR);
            return false;
        }

        return true;
    }

    // ---------------------------------------------------------------------------------------------------- Hooks

    /**
     * File with the hooks of this site. The one of application/config goes first: when the Plugin Manager updates the
     * plugin, LimeSurvey deletes the folder of the plugin, and a file of hooks that is there gets lost.
     *
     * @return string
     */
    private function getHookFile()
    {
        foreach ([Yii::app()->getBasePath() . DIRECTORY_SEPARATOR . 'config', __DIR__] as $folder) {
            if (is_file($folder . DIRECTORY_SEPARATOR . self::HOOK_FILE)) {
                return $folder . DIRECTORY_SEPARATOR . self::HOOK_FILE;
            }
        }

        return __DIR__ . DIRECTORY_SEPARATOR . self::HOOK_DIST_FILE;
    }

    private function loadHooks()
    {
        require_once $this->getHookFile();
    }

    /**
     * Whether the hooks in use are in the folder of the plugin and do something: their code, without the comments, is
     * not the one of the distributed file.
     */
    private function areHooksInPluginFolder()
    {
        $hookFile = __DIR__ . DIRECTORY_SEPARATOR . self::HOOK_FILE;

        return $this->getHookFile() === $hookFile
            && php_strip_whitespace($hookFile) !== php_strip_whitespace(__DIR__ . DIRECTORY_SEPARATOR . self::HOOK_DIST_FILE);
    }

    // ------------------------------------------------------------------------------------------------------ Log

    /**
     * Writes to the log, if it is enabled in the settings.
     *
     * @param string $message
     * @param string $level
     */
    private function audit($message, $level = \CLogger::LEVEL_TRACE)
    {
        if (!$this->get('audit', null, null, false)) {
            return;
        }
        $this->addLogRoute();
        // What a user types must not make new lines in the log
        $this->log(preg_replace('/[\x00-\x1F\x7F]+/', ' ', $message), $level);
    }

    /**
     * LimeSurvey 6 writes what the plugins log to tmp/runtime/plugin.log. LimeSurvey 7 does not, unless it is added to
     * its configuration: then this plugin does it for its own messages.
     */
    private function addLogRoute()
    {
        $router = Yii::app()->getComponent('log');
        if (!$router instanceof CLogRouter) {
            return;
        }
        $category = 'plugin.' . static::$name;
        foreach ($router->getRoutes() as $route) {
            if (!$route instanceof CLogRoute || !$route->enabled || $route instanceof CWebLogRoute) {
                continue;
            }
            $categories = is_array($route->categories) ? $route->categories : preg_split('/[\s,]+/', (string)$route->categories);
            if (array_intersect(['', '*', 'plugin.*', $category], $categories)) {
                return;
            }
        }
        $route = new CFileLogRoute();
        $route->logFile = 'plugin.log';
        $route->levels = 'trace, info, warning, error';
        $route->categories = $category;
        $route->init();
        $router->setRoutes([__CLASS__ => $route]);
    }
}
