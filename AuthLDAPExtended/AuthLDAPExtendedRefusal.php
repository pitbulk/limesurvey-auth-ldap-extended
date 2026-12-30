<?php
/*
 * AuthLDAPExtended Authentication plugin for LimeSurvey
 * Copyright (C) 2025-2026 Sixto Pablo Martin Garcia <sixto.martin.garcia@gmail.com>
 */

if (!defined('BASEPATH')) {
    exit('No direct script access allowed');
}

/**
 * Why a user cannot log in or cannot be created. The message is for the administrator (the log, the user management);
 * the user who logs in only reads the user message.
 */
class AuthLDAPExtendedRefusal extends Exception
{
    /** @var string */
    private $userMessage;

    /**
     * @param string $reason For the administrator
     * @param int $code One of the ERROR_ constants of AuthPluginBase
     * @param string $userMessage Empty for the message of LimeSurvey, "Incorrect username and/or password!"
     */
    public function __construct($reason, $code, $userMessage = '')
    {
        parent::__construct($reason, $code);
        $this->userMessage = $userMessage;
    }

    /**
     * @return string
     */
    public function getUserMessage()
    {
        return $this->userMessage;
    }
}
