<?php
/*
 * AuthLDAPExtended Authentication plugin for LimeSurvey
 * Copyright (C) 2025-2026 Sixto Pablo Martin Garcia <sixto.martin.garcia@gmail.com>
 *
 * To customize the hooks, copy this file to application/config/auth_ldap_hooks.php and change it there.
 * The plugin also uses auth_ldap_hooks.php of its own folder, but LimeSurvey deletes that folder
 * when the plugin is updated from the Plugin Manager.
 *
 * $ldap_entry is the answer of ldap_get_entries(). It only has the attributes that are named in the settings of
 * the plugin, with their names in lowercase: $ldap_entry[0]['mail'][0]
 */

if (!defined('BASEPATH')) {
    exit('No direct script access allowed');
}

// Use this hook to retrieve/modify the names of the roles to be assigned to the logged user
// A user with a role only has the permissions of their roles, not the ones given to the user directly
function auth_ldap_hook_extend_roles($authLdapExtended, $roles, $oUser, $updating = false)
{
    return $roles;
}

// Use this hook to retrieve/modify the names of the groups to be assigned to the logged user
function auth_ldap_hook_extend_groups($authLdapExtended, $groups, $oUser, $updating = false)
{
    return $groups;
}

// Use this hook to verify/modify the user data (name, mail). The username cannot be changed
function auth_ldap_hook_modify_userdata($authLdapExtended, $ldap_entry, $user_data)
{
    return $user_data;
}

// Use this hook to authorize a user that already exists. Return false to refuse the login
// $ldap_entry is empty if the entry could not be read, which only happens with simple bind
function auth_ldap_hook_authorize_user($authLdapExtended, $ldap_entry, $user_data, $user)
{
    $authorized = true;
    return $authorized;
}

// Use this hook to authorize the creation of a user. Return false to refuse it
function auth_ldap_hook_authorize_user_creation($authLdapExtended, $ldap_entry, $user_data)
{
    $authorized = true;
    return $authorized;
}

// Use this hook to modify something from the user object before log in
function auth_ldap_hook_before_successfully_login($authLdapExtended, $oUser, $updating = false)
{
    return $oUser;
}
