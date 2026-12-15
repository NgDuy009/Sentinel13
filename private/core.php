<?php
declare(strict_types=1);
if (!defined('SENTINEL')) { http_response_code(403); exit; }
require_once __DIR__.'/security.php';require_once __DIR__.'/v8.php';
require_once __DIR__.'/protection.php';
require_once __DIR__.'/automation.php';require_once __DIR__.'/pulse.php';
require_once __DIR__.'/response.php';require_once __DIR__.'/feedback.php';require_once __DIR__.'/support.php';
const EVENT_LABELS=[
    'CASE_CHECK'=>'Đang kiểm tra','CASE_DONE'=>'Đã xử lý','CASE_FALSE'=>'Cảnh báo nhầm',
    'CASE_REOPEN'=>'Mở lại cảnh báo','ADMIN_REVOKE'=>'Quản trị viên thu hồi phiên',
    'CONTAIN'=>'Khóa khẩn cấp và thu hồi phiên','PRELOCK'=>'Sắp tạm khóa tài khoản','MFA_PAUSE'=>'Tạm dừng xác minh hai bước','MULTI_SOURCE'=>'Nhiều IP đăng nhập sai','ADMIN_DENIED'=>'Xác nhận quản trị thất bại','RATE_BLOCK'=>'Yêu cầu bị giới hạn','EMAIL_VERIFY'=>'Xác minh email','EMAIL_CHANGE'=>'Yêu cầu xác minh email','RESET_SELF'=>'Khôi phục mật khẩu','SUSPICIOUS'=>'Chủ tài khoản báo truy cập lạ','MFA_FAIL'=>'Sai xác thực hai bước','MFA_ON'=>'Bật xác thực hai bước','MFA_OFF'=>'Tắt xác thực hai bước','RECOVERY_USED'=>'Dùng mã khôi phục','SESSION_REVOKE'=>'Thu hồi phiên','MANUAL_LOCK'=>'Tạm khóa thủ công','PERMANENT_LOCK'=>'Khóa vô thời hạn','SUCCESS'=>'Thành công','FAIL'=>'Sai thông tin','LOCK'=>'Khóa tạm thời','BLOCKED'=>'Bị từ chối','RATE_LIMIT'=>'Giới hạn IP','NEW_CLIENT'=>'Trình duyệt mới','REGISTER'=>'Đăng ký','UNLOCK'=>'Mở khóa','DISABLE'=>'Vô hiệu hóa','ENABLE'=>'Kích hoạt','PASSWORD'=>'Đổi mật khẩu','LOGOUT'=>'Đăng xuất','NEW_IP'=>'IP mới','RECOVERED'=>'Đăng nhập thành công có dấu hiệu rủi ro','MULTI_ACCOUNT'=>'Nhiều tài khoản sai từ một IP','POLICY'=>'Đổi chính sách','EDIT'=>'Cập nhật hồ sơ','RESET_PASSWORD'=>'Đặt lại mật khẩu','CREATE_USER'=>'Tạo tài khoản'];
function db(bool $withDb=true): PDO { global $cfg; $dsn='mysql:host='.$cfg['host'].';port='.$cfg['port'].($withDb?';dbname='.$cfg['database']:'').';charset=utf8mb4'; $conn=new PDO($dsn,$cfg['username'],$cfg['password'],[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC,PDO::ATTR_EMULATE_PREPARES=>false]);$conn->exec('SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED');return $conn; }
function q(PDO $db,string $sql,array $params=[]): PDOStatement { $s=$db->prepare($sql);$s->execute($params);return $s; }
function one(PDO $db,string $sql,array $p=[]): ?array { return q($db,$sql,$p)->fetch()?:null; }
function e($v): string { return htmlspecialchars((string)$v,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8'); }
function inp(string $k): string { return is_string($_POST[$k]??null)?$_POST[$k]:''; }
function param(string $k,string $d=''): string { return is_string($_GET[$k]??null)?$_GET[$k]:$d; }
function href(string $p='dashboard',array $extra=[]): string {return 'index.php?'.http_build_query(['page'=>$p]+$extra);}
function go(string $p='dashboard'): void {header('Location: '.href($p),true,303);exit;}
function flash(string $message,string $type='success'): void {$_SESSION['flash']=[$message,$type];}
function csrf(): string {return $_SESSION['csrf']??=bin2hex(random_bytes(32));}
function token(): string {return '<input type="hidden" name="csrf" value="'.e(csrf()).'">';}
function check_csrf(): void {if(!hash_equals(csrf(),inp('csrf'))){http_response_code(403);exit('Yêu cầu không hợp lệ (CSRF). Tải lại trang.');}}
function client_ip(): string {return filter_var($_SERVER['REMOTE_ADDR']??'',FILTER_VALIDATE_IP)?$_SERVER['REMOTE_ADDR']:'unknown';}
function client_agent(): string { $s=substr($_SERVER['HTTP_USER_AGENT']??'Không rõ',0,240);return preg_match('//u',$s)?$s:'Không rõ'; }
function stamp($t): string {return $t?date('d/m/Y H:i:s',(int)$t):'—';}
function event(PDO $db,string $type,?array $u,string $name,string $detail,?int $at=null): int {q($db,'INSERT INTO events(user_id,username,event_type,ip,client,detail,created_at) VALUES(?,?,?,?,?,?,?)',[$u['id']??null,$u['username']??$name,$type,client_ip(),client_agent(),$detail,$at??time()]);return (int)$db->lastInsertId();}
function username_ok(string $u): bool {return (bool)preg_match('/^[a-z0-9_]{3,32}$/D',$u);}
function reset_auth(): void {unset($_SESSION['gate'],$_SESSION['lock_origin'],$_SESSION['handoff'],$_SESSION['login_hints'],$_SESSION['elevated'],$_SESSION['uid'],$_SESSION['version'],$_SESSION['last'],$_SESSION['mfa_pending'],$_SESSION['recovery_once'],$_SESSION['sid'],$_SESSION['session_secret'],$_SESSION['pending_login']);session_regenerate_id(true);$_SESSION['csrf']=bin2hex(random_bytes(32));}
function current_user(PDO $db,bool $touch=true): ?array {global $cfg;if(empty($_SESSION['uid']))return null;$u=one($db,'SELECT * FROM users WHERE id=?',[$_SESSION['uid']]);$now=time();$sid=(int)($_SESSION['sid']??0);$secret=$_SESSION['session_secret']??'';
 if(!$u||!$u['enabled']||!empty($u['permanent_locked'])||(int)$u['session_version']!==(int)($_SESSION['version']??0)||!$sid||!is_string($secret)||!one($db,'SELECT id FROM sessions WHERE id=? AND user_id=? AND token_hash=? AND session_version=? AND revoked_at IS NULL AND expires_at>? AND last_seen>=?',[$sid,$u['id'],hash('sha256',$secret),$u['session_version'],$now,$now-$cfg['session_idle']])){
     if($touch){
         $reason=$u&&is_string($secret)?revoked_message($db,$u,$sid,$secret,$now):null;
         reset_auth();
         if ($reason) flash($reason,'danger');
     }
     return null;
 }
 if($touch){q($db,'UPDATE sessions SET last_seen=? WHERE id=? AND revoked_at IS NULL',[$now,$sid]);$_SESSION['last']=$now;}return $u;}
function rate_allow(PDO $db,string $name): bool {global $cfg;$ip=client_ip();$now=time();$db->beginTransaction();try{q($db,'INSERT IGNORE INTO rate_limits(ip,window_start,hits,warned) VALUES(?,?,0,0)',[$ip,$now]);$r=one($db,'SELECT * FROM rate_limits WHERE ip=? FOR UPDATE',[$ip]);$now=time();if($now-(int)$r['window_start'] >= $cfg['rate_window']){$r['window_start']=$now;$r['hits']=0;$r['warned']=0;}$multi=(int)$r['blocked_until']>$now;$allowed=source_allowed((int)$r['hits'],(int)$r['blocked_until'],$now,$cfg);if($allowed){$r['hits']++;}else{$until=$multi?(int)$r['blocked_until']:(int)$r['window_start']+$cfg['rate_window'];$eid=event($db,'RATE_BLOCK',null,$name,($multi?'Nguồn bị hạn chế do nhiều tài khoản thất bại':'Vượt giới hạn yêu cầu theo IP').'; thử lại sau '.stamp($until));if(!$multi&&!$r['warned']){$id=event($db,'RATE_LIMIT',null,$name,'Vượt '.$cfg['rate_max'].' yêu cầu / '.$cfg['rate_window'].' giây. Thử lại sau '.stamp($until));context_event($db,$id,'IP_RATE',(int)$r['window_start'],$now,'Chặn nguồn IP, không khóa tài khoản',$until,[$eid]);$r['warned']=1;}}q($db,'UPDATE rate_limits SET window_start=?,hits=?,warned=? WHERE ip=?',[$r['window_start'],$r['hits'],$r['warned'],$ip]);$db->commit();return $allowed;}catch(Throwable $ex){$db->rollBack();throw $ex;}}
function detect_multi(PDO $db):void {$ip=client_ip();$now=time();$since=$now-300;
 // Serialize decisions per IP; called inside the login transaction after logging a failed password.
 $rate=one($db,'SELECT * FROM rate_limits WHERE ip=? FOR UPDATE',[$ip]);$r=one($db,"SELECT COUNT(DISTINCT username) AS n FROM events WHERE ip=? AND event_type='FAIL' AND username<>'[invalid]' AND created_at>=?",[$ip,$since]);if((int)$r['n']<10)return;$prior=one($db,"SELECT id FROM events WHERE ip=? AND event_type='MULTI_ACCOUNT' AND created_at>=? ORDER BY id DESC LIMIT 1",[$ip,$since]);$ids=evidence_ids($db,"SELECT id FROM events WHERE ip=? AND event_type='FAIL' AND created_at>=? ORDER BY id LIMIT 200",[$ip,$since]);
 if(!$prior){$id=event($db,'MULTI_ACCOUNT',null,'—',$r['n'].' tên đăng nhập khác nhau thất bại từ cùng IP trong 5 phút');context_event($db,$id,'MULTI_ACCOUNT',$since,$now,'Cảnh báo quản trị; tiếp tục sai sẽ chặn IP 60 giây',null,$ids);}
 elseif($rate&&(int)$rate['blocked_until']<=$now){$until=$now+60;q($db,'UPDATE rate_limits SET blocked_until=?,blocked_event_id=? WHERE ip=?',[$until,$prior['id'],$ip]);q($db,"UPDATE event_context SET window_start=?,window_end=?,decision=?,expires_at=?,evidence_ids=? WHERE event_id=?",[$since,$now,'Đã hạn chế nguồn 60 giây vì hành vi tiếp diễn; không khóa các tài khoản dùng chung IP',$until,json_encode($ids),$prior['id']]);}
}
function finish_login(PDO $db,array $u,int $now):array {global $cfg;$name=$u['username'];$fp=client_fingerprint();$known=one($db,'SELECT fingerprint FROM known_clients WHERE user_id=? AND fingerprint=?',[$u['id'],$fp]);$prior=one($db,'SELECT fingerprint FROM known_clients WHERE user_id=? LIMIT 1',[$u['id']]);[$recentStart,$recent]=failure_window_state($db,$u,$now);
 q($db,"UPDATE users SET failed_count=0,first_failure=0,locked_until=0,lock_reason='',last_login=? WHERE id=?",[$now,$u['id']]);
 $success=event($db,'SUCCESS',$u,$name,'Đăng nhập hợp lệ',$now);$sid=session_issue($db,$u,$success);
 if($u['last_login']&&!one($db,"SELECT id FROM events WHERE user_id=? AND event_type='SUCCESS' AND ip=? AND id<>? LIMIT 1",[$u['id'],client_ip(),$success])){$id=event($db,'NEW_IP',$u,$name,'IP mới; chỉ ghi nhận ngữ cảnh, không tự khóa');context_event($db,$id,'NEW_IP',$now,$now,'Ghi nhận ngữ cảnh',null,[$success]);}
 if(!$known){q($db,'INSERT INTO known_clients(user_id,fingerprint,first_seen,last_seen) VALUES(?,?,?,?)',[$u['id'],$fp,$now,$now]);if($prior){$id=event($db,'NEW_CLIENT',$u,$name,'Trình duyệt chưa ghi nhận; kiểm tra phiên #'.$sid['id']);context_event($db,$id,'NEW_CLIENT',$now,$now,'Thông báo chủ tài khoản; kiểm tra phiên',null,[$success]);}}else q($db,'UPDATE known_clients SET last_seen=? WHERE user_id=? AND fingerprint=?',[$now,$u['id'],$fp]);
 if(unusual_recovery($recent,!$known&&(bool)$prior)){$start=$recentStart;$ids=failure_evidence($db,$u,$start,$now,$success);$ids[]=$success;$id=event($db,'RECOVERED',$u,$name,'Đăng nhập thành công sau '.$recent.' lần sai trong '.max(1,(int)ceil(($now-$start)/60)).' phút'.(!$known&&$prior?', trình duyệt mới':'').'; kiểm tra phiên #'.$sid['id']);context_event($db,$id,'RECOVERED',$start,$now,'Cảnh báo; xác thực bổ sung nếu đã bật',null,$ids);}
 $db->commit();session_bind($u,$sid);return [true,'',200];}
function login(PDO $db,string $name,string $password): array {global $cfg;unset($_SESSION['pending_login']);$name=strtolower(trim($name));$safe=username_ok($name)?$name:'[invalid]';if(!rate_allow($db,$safe)){$wait=rate_retry_after($db);if(PHP_SAPI!=='cli')header('Retry-After: '.$wait);return [false,'Quá nhiều yêu cầu. Vui lòng thử lại sau '.$wait.' giây.',429,$wait];}$db->beginTransaction();try{$u=username_ok($name)?one($db,'SELECT * FROM users WHERE username=? FOR UPDATE',[$name]):null;
 $hash=$u['password_hash']??dummy_hash();$correct=verify_password($password,$hash);$now=time();$generic='Không thể đăng nhập. Kiểm tra thông tin hoặc thử lại khi hết thời gian khóa.';
 if(!$u){event($db,'FAIL',null,$safe,'Thông tin xác thực không hợp lệ');detect_multi($db);$db->commit();return [false,$generic,401];}
 if(account_status($u)!=='active'){$state=account_status($u);$eid=event($db,'BLOCKED',$u,$name,$state==='temporary'?'Tạm khóa đến '.stamp($u['locked_until']):'Tài khoản không được phép đăng nhập: '.ACCOUNT_STATES[$state],$now);context_event($db,$eid,'ACCOUNT_STATUS',$now,$now,'Từ chối cấp phiên mới',$state==='temporary'?(int)$u['locked_until']:null);$db->commit();return [false,$generic,401];}
 if (!$correct) {
    $notice=record_password_failure($db,$u,$now);
    $db->commit();
    if ($notice) notify_security($u,...$notice);
    return [false,$generic,401,null,($notice[0]??'')==='LOCK'?(int)$notice[1]:null];
 }
 if (mfa_record($db,(int)$u['id'],true)) {
    if (factor_pause_until($db,(int)$u['id'],$now)) {
        event($db,'BLOCKED',$u,'','Bước xác minh thứ hai đang tạm dừng',$now);
        $db->commit();
        return [false,$generic,401];
    }
    $db->commit();session_regenerate_id(true);
    $_SESSION['csrf']=bin2hex(random_bytes(32));
    $_SESSION['pending_login']=['uid'=>(int)$u['id'],'version'=>(int)$u['session_version'],'expires'=>$now+300,'tries'=>0];
    return [false,'',202];
 }
 return finish_login($db,$u,$now);}catch(Throwable $ex){if($db->inTransaction())$db->rollBack();throw $ex;}}
function installed(PDO $db): bool {return (bool)one($db,"SELECT id FROM users WHERE role='admin' LIMIT 1");}
function scope(array $u): array {return $u['role']==='admin'?['1=1',[]]:['user_id=?',[$u['id']]];}
function filters(array $u,?PDO $db=null): array {[$where,$args]=scope($u);
if ($u['role']==='admin' && param('owner')!=='') {
    $where.=' AND user_id=?'; $args[]=filter_var(param('owner'),FILTER_VALIDATE_INT,['options'=>['min_range'=>1]])?:0;
}
if($db&&(int)param('case')>0){[$aw,$aa]=alert_where($u);$r=one($db,'SELECT * FROM events WHERE id=? AND '.$aw,array_merge([(int)param('case')],$aa));if($r){[, $ids]=alert_evidence($db,$r);$where.=' AND id IN ('.implode(',',array_fill(0,count($ids),'?')).')';$args=array_merge($args,$ids);}else $where.=' AND 1=0';}if($db&&(int)param('event')>0){$r=one($db,'SELECT * FROM events WHERE id=? AND '.$where,array_merge([(int)param('event')],$args));if($r){$where.=' AND created_at>=? AND created_at<=?';$args[]=(int)$r['created_at']-300;$args[]=(int)$r['created_at']+300;if($r['user_id']){$where.=' AND user_id=?';$args[]=$r['user_id'];}else{$where.=' AND ip=?';$args[]=$r['ip'];}}else $where.=' AND 1=0';}if(param('group')==='denied')$where.=" AND event_type IN ('FAIL','BLOCKED','RATE_BLOCK','MFA_FAIL')";$type=param('type');if($u['role']==='admin'&&in_array(param('risk'),['high','medium','normal'],true)){$types=array_values(array_filter(array_keys(EVENT_LABELS),fn($t)=>risk_level($t)===param('risk')));$where.=' AND event_type IN ('.implode(',',array_fill(0,count($types),'?')).')';$args=array_merge($args,$types);}$search=trim(param('search'));if(isset(EVENT_LABELS[$type])){$where.=' AND event_type=?';$args[]=$type;}if($search!==''){$detail=$u['role']==='admin'?'detail':"CASE WHEN detail LIKE 'Quản trị %' OR detail LIKE 'Thực hiện bởi quản trị %' THEN '' ELSE detail END";
$where.=' AND (username LIKE ? OR ip LIKE ? OR client LIKE ? OR '.$detail.' LIKE ?)';for($i=0;$i<4;$i++)$args[]='%'.substr($search,0,80).'%';}foreach(['from','to'] as $k){$v=param($k);if(preg_match('/^\d{4}-\d{2}-\d{2}$/D',$v)&&($d=DateTimeImmutable::createFromFormat('!Y-m-d',$v))&&$d->format('Y-m-d')===$v){$where.=$k==='from'?' AND created_at>=?':' AND created_at<?';$args[]=($k==='from'?$d:$d->modify('+1 day'))->getTimestamp();}}return [$where,$args];}
function csv_safe($s): string {$s=(string)$s;return preg_match('/^[\s]*[=+\-@\t\r]/u',$s)?"'".$s:$s;}
