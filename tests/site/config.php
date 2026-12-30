<?php if (!defined('BASEPATH')) exit('No direct script access allowed');
return array(
    'components' => array(
        'db' => array('connectionString' => 'mysql:host=db;port=3306;dbname=limesurvey;', 'emulatePrepare' => true,
            'username' => 'root', 'password' => '', 'charset' => 'utf8mb4', 'tablePrefix' => 'lime_'),
        'urlManager' => array('urlFormat' => 'path', 'rules' => array(), 'showScriptName' => true),
    ),
    'config' => array('debug' => 0, 'debugsql' => 0, 'use_one_time_passwords' => true, 'maxLoginAttempt' => 1000),
);
