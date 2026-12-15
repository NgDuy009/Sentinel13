<?php
declare(strict_types=1);
ini_set('display_errors','0');
header_remove('X-Powered-By');
header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
header('Cross-Origin-Opener-Policy: same-origin');
header('Cross-Origin-Resource-Policy: same-origin');
set_exception_handler(static function(Throwable $e) {
    error_log('Sentinel exception '.get_class($e).' code '.$e->getCode());
    if (!headers_sent()) http_response_code(503);
    exit('Chưa thể xử lý. Hãy kiểm tra dịch vụ và nhật ký lỗi trên máy chủ.');
});
define('SENTINEL',true);$cfg=require __DIR__.'/private/config.php';require __DIR__.'/private/core.php';require __DIR__.'/private/upgrade.php';require __DIR__.'/private/actions_v8.php';require __DIR__.'/private/live.php';date_default_timezone_set('Asia/Ho_Chi_Minh');
if (!in_array($_SERVER['REQUEST_METHOD'],['GET','HEAD','POST'],true)) {
    header('Allow: GET, HEAD, POST'); http_response_code(405); exit;
}
if ($cfg['local_only'] && !preg_match('/^(localhost|127\.0\.0\.1|\[::1\])(:[0-9]{1,5})?$/iD',$_SERVER['HTTP_HOST']??'')) {
    http_response_code(403); exit('Hãy mở Sentinel qua địa chỉ localhost.');
}
if(!$cfg['local_only']&&(empty($_SERVER['HTTPS'])||$_SERVER['HTTPS']==='off')){http_response_code(403);exit('Cần HTTPS để triển khai ngoài localhost.');}
if($cfg['local_only']&&!in_array(client_ip(),['127.0.0.1','::1','::ffff:127.0.0.1'],true)){http_response_code(403);exit('Sentinel chỉ chạy trên localhost.');}
header('X-Content-Type-Options: nosniff');header('X-Frame-Options: DENY');header('Referrer-Policy: no-referrer');header("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");header('Cache-Control: no-store');
// Keep session files separate from other XAMPP projects and outside the document root.
$sessionDir=dirname($cfg['mfa_key_path']).'/sessions';
if (!is_dir($sessionDir) && !@mkdir($sessionDir,0700,true) && !is_dir($sessionDir)) {
    http_response_code(503);exit('Kiểm tra quyền ghi thư mục sentinel-data-v11 ngoài htdocs.');
}
$docRoot=realpath($_SERVER['DOCUMENT_ROOT']??'');
if (!$docRoot || !realpath($sessionDir) || str_starts_with(strtolower(realpath($sessionDir).DIRECTORY_SEPARATOR),strtolower(rtrim($docRoot,DIRECTORY_SEPARATOR).DIRECTORY_SEPARATOR))) {
    http_response_code(503);exit('Thư mục dữ liệu phải nằm ngoài web. Đặt Sentinel_XAMPP trực tiếp trong htdocs.');
}
session_save_path($sessionDir);
ini_set('session.gc_maxlifetime','43200');
ini_set('session.gc_probability','1');
ini_set('session.gc_divisor','100');
ini_set('session.use_strict_mode','1');ini_set('session.use_only_cookies','1');ini_set('session.use_trans_sid','0');session_name('SENTINEL11');session_set_cookie_params(['lifetime'=>0,'path'=>rtrim(str_replace('\\','/',dirname($_SERVER['SCRIPT_NAME'])),'/').'/','secure'=>!empty($_SERVER['HTTPS'])&&$_SERVER['HTTPS']!=='off','httponly'=>true,'samesite'=>'Lax']);if(!session_start()){http_response_code(503);exit('Không thể tạo phiên. Kiểm tra thư mục session của PHP.');}
$page=param('page','dashboard');$method=$_SERVER['REQUEST_METHOD'];$error='';$notice=null;$u=null;$ready=false;$conn_error=false;
try {
    $db=db();
    if ($page==='live') live_endpoint($db,$method);
    if ($page==='gate_status') {
        if($method!=='GET'||isset($_SESSION['uid'])||empty($_SESSION['gate']['nonce'])
            || !hash_equals($_SESSION['gate']['nonce'],$_SERVER['HTTP_X_SENTINEL_GATE']??'')) live_json(['error'=>'expired'],403);
        require_once __DIR__.'/private/ui_helpers.php';
        $status=gate_payload($db);session_write_close(); live_json($status);
    }
    $ready=installed($db);
} catch (Throwable $ex) {
    $conn_error=!($ex instanceof PDOException && in_array((int)($ex->errorInfo[1]??0),[1049,1146],true));
}
if(in_array($page,['live','gate_status'],true)) live_json(['error'=>'unavailable'],503);
if (!$ready) {
    $page='setup';
    if ($conn_error) {
        http_response_code(503);
        $error='Chưa kết nối được MySQL. Bật MySQL trong XAMPP, kiểm tra cổng và tài khoản kết nối rồi tải lại.';
        require __DIR__.'/private/views.php';exit;
    }
    if (!$cfg['local_only']) {http_response_code(503);exit('Chỉ khởi tạo ở chế độ cục bộ.');}
    if ($method==='POST') {
        check_csrf();
        if (inp('action')==='install') {
            try {
                setup_account(strtolower(trim(inp('username'))),inp('password'),inp('confirm'));
                reset_auth();
                flash('Đã tạo quản trị viên. Đăng nhập và thiết lập xác thực hai bước.');
                go('login');
            } catch (InvalidArgumentException $ex) {
                $error=$ex->getMessage();
            } catch (Throwable $ex) {
                error_log('Sentinel setup failed: '.get_class($ex).' code '.$ex->getCode());
                $error='Chưa khởi tạo được. Kiểm tra MySQL, PDO MySQL, quyền ghi và tài khoản đã tồn tại. Tải lại sau khi sửa.';
            }
        }
    }
    require __DIR__.'/private/views.php';exit;
}
try{
    // Do not repeat schema probes on every login or form submission.
    if (empty($cfg['restricted']) && empty($_SESSION['schema15'])) {
        upgrade_schema($db); $_SESSION['schema15']=true;
    }
    load_policy($db);
}catch(Throwable $ex){error_log('Sentinel upgrade: '.$ex->getMessage());http_response_code(503);exit('Không thể cập nhật cấu trúc dữ liệu. Kiểm tra quyền CREATE TABLE của MySQL. Dữ liệu cũ không bị xóa.');}
if ($page==='continue') {
    if ($method!=='POST') live_json(['error'=>'method'],405);
    check_csrf();
    $u=current_user($db);
    if (!$u) live_json(['error'=>'expired'],401);
    live_json(['at'=>time(),'expires'=>session_deadline($db,$u)]);
}
if ($method==='POST') check_csrf();
$u=current_user($db);
if($method==='POST'){
 $action=inp('action');
 try{
 if ($action==='admin_verify' || $action==='admin_end' || in_array($action,PRIVILEGED,true)) {
     if (!$u || $u['role']!=='admin') { http_response_code(403);exit('Không có quyền.'); }
     $back=in_array($page,['logs','policy','users','support'],true)?$page:'admin';
     if ($action==='admin_end' || $action==='admin_verify') {
         unset($_SESSION['elevated']);
         if ($action==='admin_verify' && !verify_admin($db,$u,inp('current_password'),inp('factor'))) {
             flash('Chưa xác nhận được. Kiểm tra mật khẩu, mã mới hoặc chờ 5 phút nếu thử quá nhiều lần.','danger');
         }
         $params=[];
         foreach (['id','owner','group','type','case','event','from','to','risk','search','state','p'] as $k) {
             if (param($k)!=='') $params[$k]=param($k);
         }
         header('Location: '.href($back,$params),true,303);exit;
     }
     if (!admin_verified($u) || account_status($u)!=='active') {
         flash('Cần xác nhận lại quyền quản trị. Thao tác chưa được thực hiện.','danger');go($back);
     }
 }
 if($action==='support_submit'&&!$u) support_submit($db);
 elseif($action==='support_decide'&&$u) support_decide($db,$u);
 elseif($action==='support_finish'&&!$u) support_finish($db);
 elseif(in_array($action,['download_csv','download_excel'],true)){
     $page=$action==='download_excel'?'export_xlsx':'export';
 }
 elseif($action==='contain'){
     $id=(int)inp('id');
     if (contain_account($db,$u,$id,inp('reason'),inp('snapshot'))) {
         flash('Đã tạm khóa và thu hồi mọi phiên của tài khoản. Đã gửi thông báo bảo mật cho chủ tài khoản.');
     } else flash('Không thể áp dụng. Kiểm tra tài khoản và lý do.','danger');
     header('Location: '.href('users',['id'=>$id]),true,303);exit;
 }
 elseif(v8_action($db,$u,$action)){}
 elseif($action==='login'&&!$u){
    $name=strtolower(trim(inp('username')));
    if(isset($_SESSION['gate'])){
        $prior=gate_status($db);
        if(($prior['name']??'')!==$name||!in_array($prior['state']??'',['wait','pending','open_pending','code','email'],true))unset($_SESSION['gate']);
    }
    $result=login($db,$name,inp('password'));
    [$ok,$error,$code]=$result;
    if($ok){$auth=current_user($db);go($auth['role']==='admin'?'admin':'account');}
    $hint=login_hint($name,$code,time(),$cfg+['retry'=>$result[3]??1]);
    if($hint!==null){
        watch_login($name,$hint,$result[4]??null);
        $error='';
        $retryName=username_ok($name)?$name:'';
    }
    http_response_code($code);$page='login';
 }
 elseif($action==='register'&&!$u){$page='register';$name=strtolower(trim(inp('username')));$display=trim(inp('display_name'));$pw=inp('password');if(!action_limit($db,'register:ip:'.client_ip(),10,600)){$error='Quá nhiều yêu cầu. Thử lại sau.';http_response_code(429);}elseif(!username_ok($name)||$display===''||strlen($display)>240||!preg_match('/^.{1,80}$/us',$display)||!password_ok($pw)||$pw!==inp('confirm')){$error='Kiểm tra tên (3–32 ký tự a-z, 0-9, _), họ tên và xác nhận. '.password_hint();}else{try{$db->beginTransaction();q($db,'INSERT INTO users(username,display_name,password_hash,created_at) VALUES(?,?,?,?)',[$name,$display,secure_password($pw),time()]);$new=['id'=>$db->lastInsertId(),'username'=>$name];event($db,'REGISTER',$new,$name,'Đăng ký tài khoản');$db->commit();flash('Tạo tài khoản thành công. Hãy đăng nhập.');go('login');}catch(PDOException $ex){if($db->inTransaction())$db->rollBack();if($ex->getCode()==='23000')$error='Tên đăng nhập không khả dụng.';else throw $ex;}}}
 elseif(!$u){go('login');}
 elseif($action==='logout'){try{q($db,'UPDATE sessions SET revoked_at=? WHERE id=? AND user_id=?',[time(),(int)($_SESSION['sid']??0),$u['id']]);event($db,'LOGOUT',$u,'','Kết thúc phiên');}finally{reset_auth();go('login');}}
 elseif($action==='password'){$page='profile';if(!action_limit($db,'sensitive:'.$u['id'],10,300)||!action_limit($db,'sensitive:ip:'.client_ip(),30,300)){flash('Quá nhiều yêu cầu. Thử lại sau.','danger');go('profile');}$new=inp('new_password');if(!reauth_password($u,inp('old_password'))||!password_ok($new)||$new!==inp('confirm')||$new===inp('old_password')){$error='Hãy chọn mật khẩu khác. Mật khẩu hiện tại hoặc mật khẩu mới/xác nhận không hợp lệ.';}else{$db->beginTransaction();try{$fresh=one($db,'SELECT * FROM users WHERE id=? FOR UPDATE',[$u['id']]);if(!$fresh||(int)$fresh['session_version']!==(int)$u['session_version']||!$fresh['enabled']||!session_is_live($db,$fresh))throw new RuntimeException('Session changed');if(($m=mfa_record($db,(int)$u['id'],true))&&!mfa_consume($db,$fresh,$m,inp('factor'))){$db->rollBack();flash('Mã xác thực bổ sung không hợp lệ.','danger');go('profile');}q($db,'UPDATE users SET password_hash=?,session_version=session_version+1 WHERE id=?',[secure_password($new),$u['id']]);revoke_all_rows($db,(int)$u['id']);event($db,'PASSWORD',$u,'','Đổi mật khẩu; thu hồi phiên cũ');$db->commit();reset_auth();flash('Đã đổi mật khẩu. Đăng nhập lại.');go('login');}catch(Throwable $ex){if($db->inTransaction())$db->rollBack();throw $ex;}}}
 elseif(in_array($action,['mfa_begin','mfa_enable','mfa_cancel','mfa_disable','revoke_sessions'],true)){
  $dest=$u['role']==='admin'?'security':'policy';
  if($action==='mfa_cancel'){unset($_SESSION['mfa_pending']);go($dest);}
  if(!action_limit($db,'sensitive:'.$u['id'],10,300)||!action_limit($db,'sensitive:ip:'.client_ip(),30,300)){flash('Quá nhiều yêu cầu. Thử lại sau.','danger');go($dest);}
  $db->beginTransaction();try{
   $fresh=one($db,'SELECT * FROM users WHERE id=? FOR UPDATE',[$u['id']]);
   if(!$fresh||!$fresh['enabled']||!empty($fresh['permanent_locked'])||(int)$fresh['session_version']!==(int)$u['session_version']||!session_is_live($db,$fresh)||!reauth_password($fresh,inp('current_password'))){$db->rollBack();flash('Mật khẩu hiện tại không hợp lệ hoặc phiên đã thay đổi.','danger');go($dest);}
   $m=mfa_record($db,(int)$u['id'],true);
   if($action==='mfa_begin'){if($m){$db->rollBack();flash('Xác thực hai bước đã bật.','danger');go($dest);}$_SESSION['mfa_pending']=['uid'=>(int)$u['id'],'raw'=>bin2hex(random_bytes(20)),'expires'=>time()+600];$db->commit();go($dest);}
   if($action==='mfa_enable'){$pending=$_SESSION['mfa_pending']??null;if($m||!$pending||$pending['uid']!==(int)$u['id']||$pending['expires']<time()){$db->rollBack();unset($_SESSION['mfa_pending']);flash('Hãy bắt đầu thiết lập lại.','danger');go($dest);}$raw=hex2bin($pending['raw']);if((int)one($db,'SELECT COUNT(*) AS n FROM account_mfa')['n']>0)security_key();$step=totp_match($raw,inp('factor'));if($step===null){$db->rollBack();flash('Mã chưa đúng. Kiểm tra giờ điện thoại và thử lại.','danger');go($dest);}[$codes,$hashes]=recovery_codes();q($db,'INSERT INTO account_mfa(user_id,secret_box,last_step,recovery_hashes,enabled_at) VALUES(?,?,?,?,?)',[$u['id'],seal_secret($raw,(int)$u['id']),$step,json_encode($hashes),time()]);$type='MFA_ON';}
   else {if($action==='mfa_disable'&&!$m){$db->rollBack();flash('Xác thực hai bước chưa bật.','danger');go($dest);}if($m&&!mfa_consume($db,$fresh,$m,inp('factor'))){$db->rollBack();flash('Mã xác thực không hợp lệ hoặc đã dùng.','danger');go($dest);}if($action==='mfa_disable'){q($db,'DELETE FROM account_mfa WHERE user_id=?',[$u['id']]);$type='MFA_OFF';}else $type='SESSION_REVOKE';}
   q($db,'UPDATE users SET session_version=session_version+1 WHERE id=?',[$u['id']]);revoke_all_rows($db,(int)$u['id']);$fresh['session_version']=(int)$fresh['session_version']+1;$priorSession=one($db,'SELECT login_event_id FROM sessions WHERE id=? AND user_id=?',[(int)($_SESSION['sid']??0),$u['id']]);$sid=$action==='revoke_sessions'?null:session_issue($db,$fresh,isset($priorSession['login_event_id'])?(int)$priorSession['login_event_id']:null);if($u['role']==='admin'&&$action==='revoke_sessions')audit_admin($db,$u,'SESSION_REVOKE',(int)$u['id'],'Tự thu hồi mọi phiên');event($db,$type,$u,'','Xác nhận bằng mật khẩu và yếu tố bổ sung nếu đã bật; thu hồi phiên cũ');$db->commit();
   if($action==='revoke_sessions'){reset_auth();flash('Đã thu hồi tất cả phiên. Hãy đăng nhập lại.');go('login');}
   session_bind($fresh,$sid);if(isset($codes))$_SESSION['recovery_once']=$codes;flash($action==='mfa_enable'?'Đã bật xác thực hai bước. Lưu mã khôi phục ngay.':'Đã tắt xác thực hai bước.');go($dest);
  }catch(Throwable $ex){if($db->inTransaction())$db->rollBack();throw $ex;}
 }
 elseif($action==='policy_save'){if($u['role']!=='admin'){http_response_code(403);exit('Không có quyền.');}if(!save_policy($db,$u,$_POST)){flash('Giá trị chính sách không hợp lệ.','danger');}else flash('Đã lưu chính sách. Áp dụng từ yêu cầu tiếp theo.');go('policy');}
 elseif($action==='edit_self'){$name=trim(inp('display_name'));if(!preg_match('/^.{1,80}$/us',$name)){flash('Tên hiển thị không hợp lệ.','danger');go('profile');}q($db,'UPDATE users SET display_name=? WHERE id=?',[$name,$u['id']]);event($db,'EDIT',$u,'','Cập nhật tên hiển thị');flash('Đã lưu hồ sơ.');go('profile');}
 elseif(in_array($action,['create_user','edit_user','reset_password'],true)){
  if($u['role']!=='admin'){http_response_code(403);exit('Không có quyền.');}
  $name=trim(inp('display_name'));$pw=inp('new_password');$username=strtolower(trim(inp('username')));
  if($action==='create_user'&&(!username_ok($username)||!preg_match('/^.{1,80}$/us',$name)||!password_ok($pw))){flash('Thông tin tài khoản không hợp lệ.','danger');go('users');}
  if($action==='edit_user'&&!preg_match('/^.{1,80}$/us',$name)){flash('Tên không hợp lệ.','danger');go('users');}
  if($action==='reset_password'&&!password_ok($pw)){flash(password_hint(),'danger');go('users');}
  $db->beginTransaction();try{assert_admin_write($db,$u);
  if($action==='create_user'){q($db,'INSERT INTO users(username,display_name,password_hash,created_at) VALUES(?,?,?,?)',[$username,$name,secure_password($pw),time()]);$target=['id'=>$db->lastInsertId(),'username'=>$username];$type='CREATE_USER';}
  else{$target=one($db,"SELECT * FROM users WHERE id=? AND role='user' FOR UPDATE",[(int)inp('id')]);if(!$target){$db->rollBack();flash('Chỉ quản lý tài khoản người dùng.','danger');go('users');}verify_target($target);if($action==='edit_user'){q($db,'UPDATE users SET display_name=? WHERE id=?',[$name,$target['id']]);$type='EDIT';}else{q($db,'UPDATE users SET password_hash=?,session_version=session_version+1 WHERE id=?',[secure_password($pw),$target['id']]);revoke_all_rows($db,(int)$target['id']);$type='RESET_PASSWORD';}}
  audit_admin($db,$u,$type,(int)$target['id'],'Quản lý tài khoản',state_snapshot($target),state_snapshot(one($db,'SELECT * FROM users WHERE id=?',[$target['id']])));$eid=event($db,$type,$target,'',owner_text($type)?:'Quản trị viên đã cập nhật tài khoản.');$db->commit();
  if($type==='RESET_PASSWORD')notify_security($target,$type,$eid,time(),null);
  flash('Đã cập nhật tài khoản.');go('users');
  }catch(PDOException $ex){if($db->inTransaction())$db->rollBack();if($ex->getCode()==='23000'){flash('Tên đăng nhập không khả dụng.','danger');go('users');}throw $ex;}}
 elseif(in_array($action,['unlock','disable','enable','manual_lock','permanent_lock','admin_revoke'],true)){if($u['role']!=='admin'){http_response_code(403);exit('Không có quyền.');}$id=(int)inp('id');$reason=trim(inp('reason'));if(!preg_match('/^.{3,180}$/us',$reason)){flash('Cần nhập lý do từ 3 đến 180 ký tự.','danger');go('users');}$db->beginTransaction();try{assert_admin_write($db,$u);$target=one($db,'SELECT * FROM users WHERE id=? FOR UPDATE',[$id]);if(!$target||$target['role']==='admin'){ $db->rollBack();flash('Không thể thay đổi tài khoản quản trị.','danger');go('users');}verify_target($target);if($action==='unlock'){q($db,"UPDATE users SET failed_count=0,first_failure=0,locked_until=0,permanent_locked=0,lock_reason='' WHERE id=?",[$id]);$type='UNLOCK';}elseif($action==='manual_lock'){ $minutes=(int)inp('minutes');if(!in_array($minutes,[5,15,60,1440],true)||!$target['enabled']||!empty($target['permanent_locked'])){$db->rollBack();flash('Trạng thái hoặc thời gian không hợp lệ.','danger');go('users');}q($db,'UPDATE users SET locked_until=?,lock_reason=? WHERE id=?',[time()+60*$minutes,$reason,$id]);$type='MANUAL_LOCK';}elseif($action==='admin_revoke'){revoke_all_rows($db,$id);q($db,'UPDATE users SET session_version=session_version+1 WHERE id=?',[$id]);$type='ADMIN_REVOKE';}elseif($action==='permanent_lock'){q($db,'UPDATE users SET permanent_locked=1,lock_reason=?,session_version=session_version+1 WHERE id=?',[$reason,$id]);$type='PERMANENT_LOCK';}else{q($db,'UPDATE users SET enabled=?,session_version=session_version+1,lock_reason=CASE WHEN ?=0 THEN ? ELSE lock_reason END WHERE id=?',[$action==='enable'?1:0,$action==='enable'?1:0,$reason,$id]);$type=strtoupper($action);}if(in_array($action,['permanent_lock','disable'],true))revoke_all_rows($db,$id);audit_admin($db,$u,$type,$id,$reason,state_snapshot($target),state_snapshot(one($db,'SELECT * FROM users WHERE id=?',[$id])));
 $at=time();
 $until=$type==='MANUAL_LOCK'?(int)one($db,'SELECT locked_until FROM users WHERE id=?',[$id])['locked_until']:null;
 $summary=owner_text($type,$until);
 $eid=event($db,$type,$target,'',$summary,$at);
 context_event($db,$eid,$type,$at,$at,EVENT_LABELS[$type],$until);
 if($action==='unlock'&&support_available($db)){
     q($db,"UPDATE support_requests SET status='unlocked',decided_at=?,expires_at=?,supplied_name='',email_hint='' WHERE user_id=? AND status='pending' AND kind='unlock' AND expires_at>?",[$at,$at+86400,$id,$at]);
 }
 $db->commit();
 notify_security($target,$type,$eid,$at,$until);
 flash(EVENT_LABELS[$type].' · '.$target['username'].'. Đã lưu nhật ký và thông báo cho chủ tài khoản.');header('Location: '.href('users',['id'=>$id]),true,303);exit;}catch(Throwable $ex){if($db->inTransaction())$db->rollBack();throw $ex;}}
 else {http_response_code(400);exit('Thao tác không hợp lệ.');}
 }catch(DecisionChanged $ex){
    if($db->inTransaction())$db->rollBack();
    flash('Dữ liệu đã thay đổi. Hãy xem lại trạng thái mới trước khi xác nhận.','danger');
    if ($action==='policy_save') go('policy');
    $dest=$action==='alert_update'?'alerts':'users';
    header('Location: '.href($dest,['id'=>(int)inp('id')]),true,303);exit;
 }catch(Throwable $ex){if($db->inTransaction())$db->rollBack();error_log('Sentinel action failed: '.get_class($ex).' code '.(string)$ex->getCode());$error='Hệ thống chưa thể xử lý. Thử lại hoặc kiểm tra MySQL.';http_response_code(500);}
}
if(!$u&&!in_array($page,['login','register','forgot','reset','restore'],true))go('login');if($u&&in_array($page,['login','register','setup'],true))go();if($u&&in_array($page,['forgot','reset','restore'],true)){flash('Bạn đang đăng nhập. Để dùng liên kết khôi phục, hãy đăng xuất rồi mở lại thư.','info');go('profile');}if($u&&$page==='dashboard')go($u['role']==='admin'?'admin':'account');if($u&&(in_array($page,['users','admin','audit','lab','support'],true)&&$u['role']!=='admin'||$page==='account'&&$u['role']!=='user')){http_response_code(403);$page='forbidden';}
if(in_array($page,['export','export_xlsx'],true)&&$u&&$u['role']!=='admin'){http_response_code(403);$page='forbidden';}
if(in_array($page,['export','export_xlsx'],true)&&$u){
 if($method!=='POST'||!in_array($action??'',['download_excel','download_csv'],true)||!admin_verified($u)||$error!==''){
     http_response_code(403);exit('Vui lòng xuất từ trang Nhật ký sau khi xác nhận quyền.');
 }
 [$w,$args]=filters($u,$db);
 // Consistent count and exported rows within a repeatable-read snapshot.
 $db->exec('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');$db->beginTransaction();try{assert_admin_write($db,$u);$matched=(int)one($db,'SELECT COUNT(*) AS n FROM events WHERE '.$w,$args)['n'];$rows=q($db,'SELECT * FROM events WHERE '.$w.' ORDER BY id DESC LIMIT 10000',$args)->fetchAll();audit_admin($db,$u,strtoupper($action),null,'Yêu cầu xuất báo cáo',[],['rows'=>count($rows),'matches'=>$matched]);$db->commit();}catch(Throwable $ex){if($db->inTransaction())$db->rollBack();throw $ex;}
 if($page==='export_xlsx'){require __DIR__.'/private/report_xlsx.php';$bytes=report_event_rows($rows,$matched,report_filter_label(),$u['username'],time());header('Content-Type: application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');header('Content-Disposition: attachment; filename="sentinel-report-'.date('Ymd-His').'.xlsx"');header('Content-Length: '.strlen($bytes));echo $bytes;exit;}
 // Semicolon-delimited CSV for common Vietnamese regional settings; XLSX is the preferred formatted report.
 header('Content-Type: text/csv; charset=utf-8');header('Content-Disposition: attachment; filename="sentinel-events.csv"');$out=fopen('php://output','w');fwrite($out,"\xEF\xBB\xBF");fputcsv($out,['ID','Tài khoản','Sự kiện','IP','Trình duyệt / hệ điều hành','Chi tiết','Thời gian'],';','"','');
 foreach($rows as $r)fputcsv($out,array_map('csv_safe',[$r['id'],$r['username'],EVENT_LABELS[$r['event_type']]??$r['event_type'],$r['ip'],browser_label($r['client']),$r['detail'],stamp($r['created_at'])]),';','"','');fclose($out);exit;
}
if(isset($_SESSION['pending_login'])&&($_SESSION['pending_login']['expires']??0)<time())unset($_SESSION['pending_login']);
$notice=$_SESSION['flash']??null;unset($_SESSION['flash']);
require __DIR__.'/private/views.php';
