<?php
// Local maintenance only. Existing per-table accounts need the new table grant once.
if(PHP_SAPI!=='cli') exit;
define('SENTINEL',true);
if(PHP_VERSION_ID<80100)exit(1);
$path=__DIR__.'/../private/';
$cfg=require $path.'config.php';
require $path.'core.php';
try {
    if (!$cfg['local_only'] || $cfg['host']!=='127.0.0.1'||!preg_match('/^[A-Za-z0-9_]{1,64}$/D',$cfg['database'])) exit(1);
    $admin=$cfg;
    define('SENTINEL_RUNTIME',true);
    $cfg=require $path.'config.php';
    $runtime=$cfg;
    try {
        $db=db();
        if (!installed($db)) exit;
        $db->query('SELECT id FROM support_requests LIMIT 0');
        exit;
    } catch(PDOException $ex) {
        $err=(int)($ex->errorInfo[1]??0);
        if($err===1049 || ($err===1146 && !isset($db)))exit;
        if(!in_array($err,[1142,1146],true))throw $ex;
    }
    $cfg=$admin;
    $db=db();
    if (!$db->query("SHOW TABLES LIKE 'users'")->fetch()||!installed($db))exit;
    upgrade_support($db);
    if(!empty($runtime['restricted'])){
        $account=$runtime['username'];
        if(!preg_match('/^sentinel_[a-f0-9]{12}$/D',$account)||$runtime['database']!==$cfg['database'])throw new RuntimeException();
        $db->exec("GRANT SELECT,INSERT,UPDATE ON `".$cfg['database']."`.support_requests TO '".$account."'@'127.0.0.1'");
    }
    $cfg=$runtime;
    db()->query('SELECT id FROM support_requests LIMIT 0');
    echo "[OK] Đã cập nhật chức năng hỗ trợ truy cập.\n";
} catch(Throwable $ex){
    fwrite(STDERR,"Kiểm tra MySQL, cấu hình kết nối và quyền tạo bảng hỗ trợ trong private/config.php.\n");exit(1);
}
