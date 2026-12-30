<?php
/** Gives a user a key for an authentication app: second_factor_key.php <uid> <secret>. As the plugin of LimeSurvey does */
define('BASEPATH', '.');
$config = [];
require '/srv/limesurvey/application/config/security.php';
$model = file_get_contents('/srv/limesurvey/application/core/plugins/TwoFactorAdminLogin/models/TFAUserKey.php');
$isOld = strpos($model, 'twoFactorUsers') !== false;
$table = $isOld ? 'lime_twoFactorUsers' : 'lime_user_mfa_settings';
// The first versions do not encrypt it
$key = $isOld ? $argv[2] : base64_encode(sodium_crypto_secretbox($argv[2], hex2bin($config['encryptionnonce']), hex2bin($config['encryptionsecretboxkey'])));
$db = new PDO('mysql:host=db;dbname=limesurvey', 'root', '');
$db->exec("CREATE TABLE IF NOT EXISTS $table (uid integer NOT NULL, secretKey varchar(255) NOT NULL, authType varchar(255) NOT NULL, firstLogin integer DEFAULT 1, forceNewFirstLogin integer DEFAULT 0)");
$db->prepare("INSERT INTO $table (uid, secretKey, authType, firstLogin) VALUES (?, ?, 'totp', 0)")->execute([$argv[1], $key]);
