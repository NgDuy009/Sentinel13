<?php
// Local XAMPP maintenance only. No existing user, password or grant is modified.
if (PHP_SAPI!=='cli') exit;
define('SENTINEL',true);
$cfg=require __DIR__.'/../private/config.php';
require __DIR__.'/../private/core.php';
if (($argv[1]??'')!=='--apply') {
    echo "Chạy sau khi cài đặt để tạo một tài khoản MySQL riêng chỉ cho website.\n";
    echo "Chỉ áp dụng khi thêm --apply. Không thay đổi tài khoản MySQL hiện có.\n";
    exit;
}
$base=dirname($cfg['mfa_key_path']);
$file=$base.'/runtime.json';
if (!$cfg['local_only'] || $cfg['host']!=='127.0.0.1' || !preg_match('/^[a-zA-Z0-9_]{1,64}$/D',$cfg['database'])) exit(1);
if (is_file($file)) {echo "Đã có cấu hình riêng. Không ghi đè.\n";exit;}
$account="sentinel_".bin2hex(random_bytes(6));
$password=bin2hex(random_bytes(32));
$owner="'".$account."'@'127.0.0.1'";
$created=false;$temp=$base.'/.runtime-'.bin2hex(random_bytes(12));
try {
    $admin=db();
    if (!installed($admin) || !is_writable($base)) throw new RuntimeException('Cài đặt trước.');
    $admin->exec('CREATE USER '.$owner.' IDENTIFIED BY '.$admin->quote($password));
    $created=true;
    $rights=[
        'SELECT, INSERT'=>['events','admin_audit_logs','alert_reads'],
        'SELECT, INSERT, UPDATE'=>['users','event_context','event_reviews','security_settings','rate_limits','action_limits','known_clients','sessions','password_reset_tokens','support_requests'],
        'SELECT, INSERT, UPDATE, DELETE'=>['account_mfa'],
    ];
    foreach ($rights as $grant=>$tables) foreach ($tables as $table) {
        $admin->exec('GRANT '.$grant.' ON `'.$cfg['database'].'`.`'.$table.'` TO '.$owner);
    }
    $cfg['username']=$account;$cfg['password']=$password;
    if (!installed(db())) throw new RuntimeException('Kết nối thử thất bại');
    $json=json_encode(['database'=>$cfg['database'],'username'=>$account,'password'=>$password],JSON_THROW_ON_ERROR);
    if (file_put_contents($temp,$json,LOCK_EX)!==strlen($json)) throw new RuntimeException('Storage');
    @chmod($temp,0600);
    if (file_exists($file)||!rename($temp,$file)) throw new RuntimeException('Write failed');
    echo "Đã tạo ".$owner." cho website. Sao lưu runtime.json ngoài thư mục web.\n";
} catch(Throwable $e) {
    if (is_file($temp)) @unlink($temp);
    if ($created) {
        try {$admin->exec('DROP USER '.$owner);} catch(Throwable $ignored) {echo "Kiểm tra lại tài khoản mới ".$owner.".\n";}
    }
    fwrite(STDERR,"Chưa áp dụng. Kiểm tra cài đặt, quyền CREATE USER, GRANT và thư mục dữ liệu.\n");
    exit(1);
}
