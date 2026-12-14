<?php
if (!defined('SENTINEL')) { http_response_code(403); exit; }
// C:\xampp\htdocs\Sentinel_XAMPP\private -> C:\xampp\sentinel-data-v11
$vault = getenv('SENTINEL_VAULT') ?: dirname(__DIR__, 3).'/sentinel-data-v11';
$config = [
    'host'=>'127.0.0.1', 'port'=>(int)(getenv('SENTINEL_DB_PORT') ?: 3306),
    'database'=>getenv('SENTINEL_DB_NAME') ?: 'sentinel_v11',
    'username'=>getenv('SENTINEL_DB_USER') ?: 'root',
    'password'=>getenv('SENTINEL_DB_PASS') === false ? '' : getenv('SENTINEL_DB_PASS'),
    'lock_after'=>5, 'failure_window'=>600, 'lock_seconds'=>900,
    'rate_max'=>30, 'rate_window'=>60, 'session_idle'=>1800,
    'local_only'=>true, 'base_url'=>getenv('SENTINEL_BASE_URL') ?: 'http://localhost/Sentinel_XAMPP',
    'mail_mode'=>'local_outbox', 'mail_from'=>'sentinel@example.test', 'retention_days'=>90,
    'mfa_key_path'=>$vault.'/mfa.key', 'mail_outbox'=>$vault.'/outbox',
];

// Web requests and the diagnostic use the restricted account once provisioned.
if ((PHP_SAPI!=='cli'||defined('SENTINEL_RUNTIME')) && is_file($vault.'/runtime.json')) {
    $runtime=json_decode(file_get_contents($vault.'/runtime.json'),true,8,JSON_THROW_ON_ERROR);
    if (($runtime['database']??null)!==$config['database'] || !preg_match('/^sentinel_[a-f0-9]{12}$/D',$runtime['username']??'')
        || !preg_match('/^[a-f0-9]{64}$/D',$runtime['password']??'')) throw new RuntimeException('Invalid runtime config');
    $config['restricted']=true;
    $config['username']=$runtime['username'];
    $config['password']=$runtime['password'];
}
return $config;
