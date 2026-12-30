<?php
/**
 * Stands between LimeSurvey and OpenLDAP to accept the login names of Active Directory: EXAMPLE\jane and
 * jane@example.com become uid=jane,ou=people,dc=example,dc=com in the bind. The rest goes through as it is.
 */
function length($n)
{
    return $n < 128 ? chr($n) : ($n < 256 ? "\x81" . chr($n) : "\x82" . pack('n', $n));
}
/** @return array [value, position after it] */
function tlv($data, $at)
{
    $n = ord($data[$at + 1]);
    $at += 2;
    if ($n > 127) {
        $bytes = $n & 127;
        $n = hexdec(bin2hex(substr($data, $at, $bytes)));
        $at += $bytes;
    }
    return [substr($data, $at, $n), $at + $n];
}
function translate($data)
{
    [$message, $end] = tlv($data, 0);
    [, $at] = tlv($message, 0);
    if ($message[$at] !== "\x60") {
        return $data;
    }
    [$bind] = tlv($message, $at);
    [, $nameAt] = tlv($bind, 0);
    [$name, $passwordAt] = tlv($bind, $nameAt);
    $name = preg_replace('/^(?:EXAMPLE\\\\([^@]+)|([^@]+)@example\.com)$/', 'uid=$1$2,ou=people,dc=example,dc=com', $name);
    $bind = substr($bind, 0, $nameAt) . "\x04" . length(strlen($name)) . $name . substr($bind, $passwordAt);
    $message = substr($message, 0, $at) . "\x60" . length(strlen($bind)) . $bind;
    return "\x30" . length(strlen($message)) . $message . substr($data, $end);
}

$server = stream_socket_server('tcp://0.0.0.0:3891');
$pairs = [];
while (true) {
    $read = [$server];
    foreach ($pairs as [$client, $ldap]) {
        array_push($read, $client, $ldap);
    }
    $write = $except = null;
    stream_select($read, $write, $except, null);
    foreach ($read as $socket) {
        if ($socket === $server) {
            $pairs[] = [stream_socket_accept($server), stream_socket_client('tcp://127.0.0.1:389')];
            continue;
        }
        foreach ($pairs as $i => [$client, $ldap]) {
            if ($socket !== $client && $socket !== $ldap) {
                continue;
            }
            $data = fread($socket, 65536);
            if ($data === '' || $data === false) {
                fclose($client);
                fclose($ldap);
                unset($pairs[$i]);
                break;
            }
            $socket === $client ? fwrite($ldap, translate($data)) : fwrite($client, $data);
        }
    }
}
