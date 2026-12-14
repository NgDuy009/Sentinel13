<?php
if (PHP_SAPI!=='cli') exit;
define('SENTINEL',true);
define('SENTINEL_RUNTIME',true);
if (PHP_VERSION_ID<80100) {echo "Cần PHP từ 8.1.\n";exit(1);}
foreach (['pdo_mysql','openssl','ctype','session'] as $ext) {
    if (!extension_loaded($ext)) {echo "Bật tiện ích PHP $ext.\n";exit(1);}
}
try {
    $cfg=require __DIR__.'/../private/config.php';
    require __DIR__.'/../private/core.php';
    $dir=dirname($cfg['mfa_key_path']);
    if (!is_writable(is_dir($dir)?$dir:dirname($dir))) {
        echo "Không có quyền ghi thư mục dữ liệu ngoài htdocs.\n";exit(1);
    }
    $exists=false;
    try {
        $db=db();$exists=installed($db);
    } catch (PDOException $ex) {
        if (!in_array((int)($ex->errorInfo[1]??0),[1049,1146],true)) throw $ex;
        db(false);
    }
    echo "[OK] PHP ".PHP_VERSION." / MySQL / ".($exists?'Đã cài đặt':'Sẵn sàng khởi tạo')."\n";
    if ($exists && $cfg['username']==='root') echo "Nên chạy GIOI_HAN_MYSQL.bat để website dùng tài khoản riêng.\n";
    if ($exists && (int)one($db,'SELECT COUNT(*) AS n FROM account_mfa')['n']>0 && !is_file($cfg['mfa_key_path'])) {
        echo "Thiếu mfa.key. Khôi phục khóa từ bản sao lưu trước khi chạy.\n";exit(1);
    }
} catch (Throwable $e) {
    echo "Không kết nối được. Bật MySQL, kiểm tra private/config.php và cấu hình dữ liệu riêng.\n";exit(1);
}
$base=rtrim($cfg['base_url'],'/');
if (!preg_match('~^https?://(?:localhost|127\\.0\\.0\\.1)(?::[0-9]{1,5})?/[a-zA-Z0-9_/-]+$~D',$base)) {
    echo "Kiểm tra lại địa chỉ localhost trong cấu hình.\n";exit(1);
}
if (ini_get('allow_url_fopen')) {
    $ctx=stream_context_create(['http'=>['timeout'=>4,'method'=>'HEAD','follow_location'=>0,'ignore_errors'=>true]]);
    foreach (['/'=>[200,303],'/private/schema.sql'=>[403,404]] as $path=>$expected) {
        $headers=@get_headers($base.$path,false,$ctx);
        $code=(int)explode(' ',$headers[0]??'HTTP 0')[1];
        if (!in_array($code,$expected,true)) {
            echo "Kiểm tra Apache, địa chỉ $base và quy tắc .htaccess. HTTP $code tại $path\n";exit(1);
        }
    }
    echo "[OK] Apache và quy tắc bảo vệ thư mục private.\n";
} else {
    echo "Chưa kiểm tra HTTP. Hãy xác nhận Apache từ chối truy cập private/schema.sql.\n";
}
echo "Mở $base/\n";
if (PHP_OS_FAMILY==='Windows' && ($argv[1]??'')==='--open' && function_exists('popen')) {
    $proc=@popen('start "" "'.$base.'/"','r');
    if (is_resource($proc)) pclose($proc);
}
