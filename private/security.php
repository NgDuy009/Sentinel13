<?php
if(!defined('SENTINEL'))exit;
// RFC 4226/6238: SHA-1, 6 digits, 30 seconds. Secrets encrypted at rest.
function b32_encode(string $raw):string {
 $alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';$bits=0;$value=0;$out='';
 foreach(unpack('C*',$raw) as $byte){$value=($value<<8)|$byte;$bits+=8;while($bits>=5){$bits-=5;$out.=$alphabet[($value>>$bits)&31];}$value&=(1<<$bits)-1;}
 if($bits)$out.=$alphabet[($value<<(5-$bits))&31];return $out;
}
function totp_code(string $raw,int $step):string {
 $mac=hash_hmac('sha1',pack('N2',intdiv($step,4294967296),$step%4294967296),$raw,true);$off=ord($mac[19])&15;
 $num=unpack('N',substr($mac,$off,4))[1]&0x7fffffff;return str_pad((string)($num%1000000),6,'0',STR_PAD_LEFT);
}
function totp_match(string $raw,string $code,int $last=-1,?int $now=null):?int {
 if(!preg_match('/^[0-9]{6}$/D',$code))return null;$step=intdiv($now??time(),30);
 foreach([$step,$step-1,$step+1] as $n)if($n>=0&&$n>$last&&hash_equals(totp_code($raw,$n),$code))return $n;return null;
}
function security_key(bool $create=false):string {
 global $cfg;$path=$cfg['mfa_key_path']??__DIR__.'/mfa.key';
 if(!is_file($path)&&!$create)throw new RuntimeException('Missing MFA key; restore backup');
 $f=fopen($path,$create?'c+b':'rb');if(!$f)throw new RuntimeException('Cannot open MFA key');
 try{if(!flock($f,$create?LOCK_EX:LOCK_SH))throw new RuntimeException('Cannot lock key');$key=stream_get_contents($f);if($key===''&&$create){$key=random_bytes(32);rewind($f);if(fwrite($f,$key)!==32)throw new RuntimeException('Cannot write key');fflush($f);@chmod($path,0600);}if(strlen($key)!==32)throw new RuntimeException('Invalid MFA key');return $key;}finally{flock($f,LOCK_UN);fclose($f);}
}
function seal_secret(string $raw,int $uid):string {$iv=random_bytes(12);$tag='';$cipher=openssl_encrypt($raw,'aes-256-gcm',security_key(true),OPENSSL_RAW_DATA,$iv,$tag,'sentinel:'.$uid,16);if($cipher===false)throw new RuntimeException('Encryption failed');return base64_encode($iv.$tag.$cipher);}
function open_secret(string $box,int $uid):string {$raw=base64_decode($box,true);if($raw===false||strlen($raw)!==48)throw new RuntimeException('Invalid MFA record');$v=openssl_decrypt(substr($raw,28),'aes-256-gcm',security_key(),OPENSSL_RAW_DATA,substr($raw,0,12),substr($raw,12,16),'sentinel:'.$uid);if($v===false)throw new RuntimeException('MFA decrypt failed');return $v;}
function mfa_record(PDO $db,int $uid,bool $lock=false):?array{return one($db,'SELECT * FROM account_mfa WHERE user_id=?'.($lock?' FOR UPDATE':''),[$uid]);}
// Caller holds users row lock and transaction. A recovery code is single-use.
function mfa_consume(PDO $db,array $u,array $m,string $code):bool {
 $code=strtoupper(trim($code));$step=totp_match(open_secret($m['secret_box'],(int)$u['id']),$code,(int)$m['last_step']);
 if($step!==null){q($db,'UPDATE account_mfa SET last_step=? WHERE user_id=?',[$step,$u['id']]);return true;}
 $code=str_replace(['-',' '],'',$code);if(!preg_match('/^[A-F0-9]{32}$/D',$code))return false;
 $hashes=json_decode($m['recovery_hashes'],true,512,JSON_THROW_ON_ERROR);$h=hash('sha256',$code);
 foreach($hashes as $i=>$stored)if(hash_equals($stored,$h)){unset($hashes[$i]);q($db,'UPDATE account_mfa SET recovery_hashes=? WHERE user_id=?',[json_encode(array_values($hashes)),$u['id']]);event($db,'RECOVERY_USED',$u,'','Đã sử dụng mã khôi phục một lần');return true;}return false;
}
function recovery_codes():array {$codes=[];$hashes=[];for($i=0;$i<8;$i++){$c=strtoupper(bin2hex(random_bytes(16)));$codes[]=implode('-',str_split($c,8));$hashes[]=hash('sha256',$c);}return [$codes,$hashes];}
function account_status(array $u):string {if(!$u['enabled'])return 'disabled';if(!empty($u['permanent_locked']))return 'permanent';if((int)$u['locked_until']>time())return 'temporary';return 'active';}
const ACCOUNT_STATES=['active'=>'Hoạt động','temporary'=>'Tạm khóa','permanent'=>'Khóa vô thời hạn','disabled'=>'Vô hiệu hóa'];
function risk_level(string $type):string {return in_array($type,['CONTAIN','MFA_PAUSE','MULTI_SOURCE','ADMIN_DENIED','LOCK','RATE_LIMIT','RATE_BLOCK','BLOCKED','MULTI_ACCOUNT','MFA_FAIL','RECOVERY_USED','MANUAL_LOCK','PERMANENT_LOCK','DISABLE','SUSPICIOUS'],true)?'high':(in_array($type,['PRELOCK','NEW_CLIENT','NEW_IP','RECOVERED','FAIL'],true)?'medium':'normal');}
function reauth_password(array $u,string $pw):bool{return verify_password($pw,$u['password_hash']);}
function browser_label(string $agent):string {if(!$agent)return 'Chưa có dữ liệu';$browser=str_contains($agent,'Edg/')?'Edge':(str_contains($agent,'Chrome/')?'Chrome':(str_contains($agent,'Firefox/')?'Firefox':(str_contains($agent,'Safari/')?'Safari':'Trình duyệt khác')));$os=str_contains($agent,'Windows')?'Windows':(str_contains($agent,'Android')?'Android':(str_contains($agent,'iPhone')?'iOS':(str_contains($agent,'Mac OS')?'macOS':(str_contains($agent,'Linux')?'Linux':'Hệ điều hành chưa rõ'))));return $browser.' · '.$os;}
