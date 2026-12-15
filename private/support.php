<?php
declare(strict_types=1);
if (!defined('SENTINEL')) exit;

function upgrade_support(PDO $db): void {
    foreach (explode(';',file_get_contents(__DIR__.'/schema.sql')) as $sql) {
        if(str_starts_with(trim($sql),'CREATE TABLE IF NOT EXISTS support_requests ')) {
            $db->exec($sql);return;
        }
    }
    throw new RuntimeException('Missing support schema');
}
function support_available(PDO $db): bool {
    static $ready=null;
    if ($ready!==null) return $ready;
    try { $db->query('SELECT id FROM support_requests LIMIT 0');return $ready=true; }
    catch (PDOException $e) {
        if(!in_array((int)($e->errorInfo[1]??0),[1142,1146],true))throw $e;
        return $ready=false;
    }
}
function support_count(PDO $db):int {
    return support_available($db)?(int)one($db,"SELECT COUNT(*) n FROM support_requests WHERE status='pending' AND expires_at>?",[time()])['n']:0;
}
function support_profile(array $u):string {
    return hash('sha256',json_encode([(int)$u['id'],$u['display_name'],$u['email'],(int)$u['email_verified_at'],(int)$u['session_version']],JSON_THROW_ON_ERROR));
}
function support_marker(PDO $db,int $uid):int {
    return (int)one($db,"SELECT MAX(id) marker FROM events WHERE user_id=? AND event_type IN ('LOCK','MANUAL_LOCK','CONTAIN','DISABLE','PERMANENT_LOCK','ENABLE','UNLOCK','PASSWORD','RESET_PASSWORD','RESET_SELF')",[$uid])['marker'];
}
function support_name(string $name):string {
    return trim(preg_replace('/\s+/u',' ',$name)??'');
}
function support_matches(array $t,array $u):bool {
    return (bool)$u['enabled']&&!$u['permanent_locked'] && $u['role']==='user'
        && hash_equals($t['profile_hash'],support_profile($u))
        && support_name($t['supplied_name'])===support_name($u['display_name'])
        && ($u['email_verified_at']?(int)$t['email_match']===1:$t['email_hint']==='');
}
// Unknown identifiers receive an identical receipt. No name, address or secret in the audit log.
// Names are retained only while the ticket is pending. Email is compared, never used as a destination.
function support_submit(PDO $db):void {
    $username=strtolower(trim(inp('support_user')));
    $name=support_name(inp('support_name'));$mail=trim(inp('support_email'));$kind=inp('kind');
    if(!username_ok($username)||!preg_match('/^[^\p{C}]{1,80}$/uD',$name)
        ||($mail!==''&&!email_ok($mail))||!in_array($kind,['reset','unlock'],true)){
        flash('Kiểm tra lại tên đăng nhập, tên hiển thị và email.','danger');go('login');
    }
    if(!support_available($db)){flash('Hỗ trợ tạm ngưng. Vui lòng liên hệ quản trị viên.','danger');go('login');}
    if(!action_limit($db,'support-ip:'.client_ip(),12,900)||!action_limit($db,'support-name:'.$username,3,900)){
        flash('Đã đạt giới hạn yêu cầu hỗ trợ. Vui lòng thử lại sau 15 phút.','danger');go('login');
    }
    $now=time();
    $db->beginTransaction();
    try {
        $u=one($db,"SELECT * FROM users WHERE username=? AND role='user' FOR UPDATE",[$username]);
        $prior=$_SESSION['gate']['ref']??'';
        $sig=hash('sha256',json_encode([$username,$name,$mail,$kind],JSON_THROW_ON_ERROR));
        if ($prior && hash_equals($_SESSION['gate']['sig']??'',$sig)
            && one($db,"SELECT id FROM support_requests WHERE ref=? AND status='pending' AND expires_at>?",[$prior,$now])){
            $db->commit();go('login');
        }
        $ref=strtoupper(bin2hex(random_bytes(6)));
        $match=$u && $u['email_verified_at'] && $mail!=='' && strcasecmp($mail,$u['email'])===0;
        q($db,'INSERT INTO support_requests(ref,user_id,kind,supplied_name,email_hint,email_match,profile_hash,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?)',
            [$ref,$u['id']??null,$kind,$name,$mail!==''?mask_email($mail):'',(int)$match,$u?support_profile($u):str_repeat('0',64),$now,$now+86400]);
        inbox_changed($db,['role'=>'admin']);
        $db->commit();
        $gate=$_SESSION['gate']??[];
        $lock=($gate['name']??'')===$username?($gate['lock']??0):0;
        $_SESSION['gate']=['name'=>$username,'nonce'=>bin2hex(random_bytes(16)),'ref'=>$ref,'sig'=>$sig,'lock'=>$lock,'end'=>$now+86400];
    } catch(Throwable $ex){if($db->inTransaction())$db->rollBack();throw $ex;}
    go('login');
}
function support_stamp(array $ticket,?array $u):string {
    return decision_tag('support',(int)$ticket['id'],[$ticket['status'],$ticket['ref'],$u?account_tag($u):'', $u?support_profile($u):'']);
}
function support_back(string $text,bool $ok=true):never {
    flash($text,$ok?'success':'danger');go('support');
}
function support_decide(PDO $db,array $actor):void {
    global $cfg;
    $choice=inp('decision');$id=(int)inp('ticket');$now=time();
    if (!in_array($choice,['decline','unlock','reset'],true)||!admin_verified($actor))support_back('Cần xác nhận quyền quản trị.',false);
    $db->beginTransaction();
    try{
        assert_admin_write($db,$actor);
        $key=one($db,'SELECT user_id FROM support_requests WHERE id=?',[$id]);
        $u=($key['user_id']??null)?one($db,"SELECT * FROM users WHERE id=? AND role='user' FOR UPDATE",[$key['user_id']]):null;
        $t=one($db,'SELECT * FROM support_requests WHERE id=? FOR UPDATE',[$id]);
        if(!$t || $t['status']!=='pending'||$t['expires_at']<=$now||!hash_equals(support_stamp($t,$u),inp('snapshot'))){
            $db->rollBack();support_back('Yêu cầu đã thay đổi hoặc hết hạn. Hãy kiểm tra lại.',false);
        }
        $ref=$t['ref'];$uid=$u?(int)$u['id']:null;
        $state='declined';$secret=null;$marker=0;$until=$now+86400;
        if($choice!=='decline'){
            if(!$u || !support_matches($t,$u) || $t['kind']!==$choice
                ||(inp('verified')!=='yes' && ($choice==='unlock'||!$u['email_verified_at']))){
                $db->rollBack();support_back('Chưa đủ điều kiện xác minh.',false);
            }
            if($choice==='unlock'){
                if(account_status($u)!=='temporary'){$db->rollBack();support_back('Tài khoản không còn bị tạm khóa.',false);}
                q($db,"UPDATE users SET locked_until=0,failed_count=0,first_failure=0,lock_reason='' WHERE id=?",[$uid]);
                $state='unlocked';
                $eid=event($db,'UNLOCK',$u,'',owner_text('UNLOCK'),$now);
                context_event($db,$eid,'UNLOCK',$now,$now,'Mở khóa theo yêu cầu đã xác minh',null);
            }else{
                $state=$u['email_verified_at']?'email':'code';
                if($state==='code'&&!$cfg['local_only']){$db->rollBack();support_back('Cần email đã xác minh.',false);}
                $secret=$state==='email'?recovery_token():strtoupper(bin2hex(random_bytes(16)));
                $marker=support_marker($db,$uid);
                $until=$now+900;
                q($db,"UPDATE support_requests SET status='expired',reset_hash=NULL WHERE user_id=? AND status IN ('email','code')",[$uid]);
            }
        }
        q($db,"UPDATE support_requests SET status=?,decided_at=?,expires_at=?,reset_hash=?,lock_marker=?,supplied_name='',email_hint='' WHERE id=?",
            [$state,$now,$until,$secret!==null?token_hash($secret):null,$marker,$id]);
        audit_admin($db,$actor,'SUPPORT_'.strtoupper($choice),$uid,'Yêu cầu #'.$ref,['status'=>'pending'],['status'=>$state]);
        inbox_changed($db,['role'=>'admin']);
        $db->commit();
    }catch(Throwable $ex){if($db->inTransaction())$db->rollBack();throw $ex;}
    if($state==='email'){
        try{$ok=deliver_mail($u['email'],'Sentinel - Account recovery',"Đặt mật khẩu mới và mở khóa bằng liên kết dùng một lần trong 15 phút.\n".mail_link('restore',$secret)."\nNếu không yêu cầu, hãy báo quản trị viên.");}
        catch(Throwable $e){$ok=false;}
        if(!$ok){
            q($db,"UPDATE support_requests SET status='failed',reset_hash=NULL WHERE id=? AND status='email'",[$id]);
            audit_admin($db,$actor,'SUPPORT_MAIL_FAILED',$uid,'Gửi thư thất bại #'.$ref);
            support_back('Không gửi được thư. Liên kết đã hủy. Kiểm tra cấu hình thư.',false);
        }
        support_back('Đã gửi liên kết đặt mật khẩu đến email đã xác minh.');
    }
    if($state==='code'){
        $_SESSION['handoff']=['ref'=>$ref,'code'=>$secret,'until'=>$until];
        go('support');
    }
    if($state==='unlocked')notify_security($u,'UNLOCK',$eid,$now,null);
    support_back($state==='declined'?'Đã từ chối yêu cầu.':'Đã mở khóa và thông báo cho người dùng.');
}
function support_finish(PDO $db):void {
    $secret=trim(inp('code'));$pw=inp('new_password');$now=time();
    if(strlen($secret)===32)$secret=strtoupper($secret);
    if(!action_limit($db,'support-redeem:'.client_ip(),10,900)){
        flash('Quá nhiều yêu cầu. Thử lại sau 15 phút.','danger');go('login');
    }
    if (!password_ok($pw)||$pw!==inp('confirm')){
        flash('Mật khẩu chưa hợp lệ hoặc chưa khớp. Mở lại liên kết hoặc nhập lại mã.','danger');go('restore');
    }
    $hash=token_hash($secret);
    $item=one($db,"SELECT id,user_id FROM support_requests WHERE reset_hash=? AND status IN ('email','code') AND expires_at>?",[$hash,$now]);
    if(!$item){flash('Mã hoặc liên kết đã hết hạn hoặc không hợp lệ.','danger');go('restore');}
    $pwHash=secure_password($pw);
    $db->beginTransaction();
    try{
        $u=one($db,"SELECT * FROM users WHERE id=? AND role='user' FOR UPDATE",[$item['user_id']]);
        $t=one($db,'SELECT * FROM support_requests WHERE id=? FOR UPDATE',[$item['id']]);
        $uid=(int)$item['user_id'];$now=time();
        if(!$u || !$u['enabled'] || $u['permanent_locked'] || !$t || !hash_equals($t['reset_hash']??'',$hash)
            || !in_array($t['status'],['email','code'],true)|| $t['expires_at']<=$now
            || !hash_equals(support_profile($u),$t['profile_hash'])||support_marker($db,$uid)!==(int)$t['lock_marker']){
            $db->rollBack();flash('Trạng thái đã thay đổi. Vui lòng yêu cầu hỗ trợ lại.','danger');go('login');
        }
        q($db,"UPDATE users SET password_hash=?,session_version=session_version+1,locked_until=0,first_failure=0,failed_count=0,lock_reason='' WHERE id=?",[$pwHash,$uid]);
        q($db,"UPDATE password_reset_tokens SET used_at=? WHERE user_id=? AND used_at IS NULL",[$now,$uid]);
        q($db,"UPDATE support_requests SET status=IF(id=?,'done','expired'),reset_hash=NULL,supplied_name='',email_hint='',expires_at=? WHERE user_id=? AND status IN ('pending','email','code')",[$item['id'],$now+86400,$uid]);
        revoke_all_rows($db,$uid);
        event($db,'RESET_SELF',$u,'','Đã đặt mật khẩu mới qua hỗ trợ. Đã thu hồi các phiên cũ.',$now);
        if($u['locked_until']>$now)event($db,'UNLOCK',$u,'','Đã mở khóa sau khi xác minh và đặt mật khẩu mới.',$now);
        inbox_changed($db,['role'=>'admin']);
        $db->commit();
    } catch(Throwable $e){if($db->inTransaction())$db->rollBack();throw $e;}
    reset_auth();
    if($u['email_verified_at']) {
        try{deliver_mail($u['email'],'Sentinel - Password changed','Mật khẩu đã thay đổi. Hãy liên hệ quản trị viên nếu không phải bạn.');}catch(Throwable $e){error_log('Sentinel recovery notice unavailable');}
    }
    flash('Đã đặt mật khẩu và mở khóa. Hãy đăng nhập bằng mật khẩu mới.');go('login');
}

// The login page may follow only its own recent attempt or a receipt stored by the server.
// There is no endpoint to query a username, ID, email address or arbitrary reference.
function watch_login(string $name,array $hint,?int $lock):void {
    if($hint['tone']==='limit')return;
    $old=$_SESSION['gate']??[];
    if(($old['name']??'')!==$name || ($old['end']??0)<=time())$old=[];
    if(!empty($old['ref'])){
        if($lock)$_SESSION['gate']['lock']=$lock;
        return;
    }
    if($hint['tone']!=='wait'){
        unset($_SESSION['gate']);
        if($lock){
            $_SESSION['lock_origin'][hash('sha256',$name)]=['id'=>$lock,'until'=>time()+$hint['duration']];
            $_SESSION['lock_origin']=array_slice($_SESSION['lock_origin'],-8,null,true);
        }
        return;
    }
    $key=hash('sha256',$name);
    $origin=$_SESSION['lock_origin'][$key]??[];
    $cause=($origin['until']??0)>time()?$origin['id']:0;
    $_SESSION['gate']=['name'=>$name,'nonce'=>bin2hex(random_bytes(16)),'hint'=>$hint,
        'end'=>$hint['until'],'lock'=>$lock?:($old['lock']??$cause)];
    unset($_SESSION['lock_origin'][$key]);
}
function gate_status(PDO $db):array {
    $g=$_SESSION['gate']??[];$now=time();
    if(!$g)return [];
    if($g['end']+900<$now){unset($_SESSION['gate']);return [];}
    $state='wait';$ref=$g['ref']??'';$until=$g['end'];
    if($ref!=='' && support_available($db)){
        $row=one($db,'SELECT status,expires_at,kind,user_id,lock_marker,profile_hash FROM support_requests WHERE ref=?',[$ref]);
        $state=$row['status']??'expired';$until=(int)($row['expires_at']??0);
        if(in_array($state,['code','email'],true)){
            $owner=one($db,"SELECT id,display_name,email,email_verified_at,session_version,enabled,permanent_locked FROM users WHERE id=? AND role='user'",[$row['user_id']]);
            if(!$owner||!$owner['enabled']||$owner['permanent_locked']||!hash_equals($row['profile_hash'],support_profile($owner))
                ||(int)$row['lock_marker']!==support_marker($db,(int)$owner['id']))$state='expired';
        }
    }
    if($until<=$now)$state=$ref?'expired':'elapsed';
    if(in_array($state,['wait','pending'],true)&&!empty($g['lock'])){
        $action=one($db,"SELECT n.event_type FROM events l JOIN events n ON n.user_id=l.user_id AND n.id>l.id
            WHERE l.id=? AND l.event_type='LOCK' AND n.event_type IN ('UNLOCK','RESET_PASSWORD','MANUAL_LOCK','PERMANENT_LOCK','DISABLE','CONTAIN','LOCK','SUCCESS')
            ORDER BY n.id DESC LIMIT 1",[$g['lock']]);
        if(($action['event_type']??'')==='UNLOCK')
            $state=$state==='pending'&&($row['kind']??'')==='reset'?'open_pending':'unlocked';
        if(($action['event_type']??'')==='RESET_PASSWORD')$state='changed';
    }
    if(in_array($state,['unlocked','done','elapsed','changed'],true))unset($_SESSION['login_hints'][hash('sha256',$g['name'])]);
    if(in_array($state,['unlocked','done','changed','expired','declined','failed','elapsed'],true)){
        $_SESSION['gate']['display_until']??=$now+300;
        if($_SESSION['gate']['display_until']<=$now){unset($_SESSION['gate']);return [];}
    }
    return ['state'=>$state,'ref'=>$ref,'until'=>$until,'name'=>$g['name'],'nonce'=>$g['nonce'],'hint'=>$g['hint']??null];
}
function render_gate_status(array $s):string {
    if(!$s)return '';
    if($s['state']==='wait'){ob_start();show_login_hint($s['hint']);return (string)ob_get_clean();}
    [$title,$line,$tone]=match($s['state']){
        'open_pending'=>['Quản trị viên đã mở khóa','Yêu cầu đặt mật khẩu mới đang chờ duyệt.','info'],
        'pending'=>['Đã gửi yêu cầu','Đang chờ quản trị viên đối chiếu.','info'],
        'unlocked'=>['Quản trị viên đã mở khóa','Bạn có thể đăng nhập bằng mật khẩu hiện tại.','good'],
        'done'=>['Đã đặt mật khẩu mới','Đăng nhập bằng mật khẩu mới.','good'],
        'code'=>['Đã duyệt yêu cầu','Nhận mã trực tiếp từ quản trị viên sau khi xác minh.','good'],
        'email'=>['Đã duyệt yêu cầu','Mở liên kết trong email khôi phục để đặt mật khẩu mới.','good'],
        'declined'=>['Yêu cầu không được duyệt','Kiểm tra lại thông tin hoặc liên hệ quản trị viên.','warn'],
        'failed'=>['Chưa gửi được thư','Liên hệ quản trị viên để được hỗ trợ.','warn'],
        'changed'=>['Mật khẩu đã thay đổi','Liên hệ quản trị viên để nhận hướng dẫn đăng nhập.','info'],
        'elapsed'=>['Đã hết thời gian chờ','Bạn có thể thử đăng nhập lại.','good'],
        default=>['Yêu cầu đã hết hiệu lực','Hãy gửi yêu cầu mới nếu vẫn cần hỗ trợ.','warn']
    };
    ob_start();?>
    <section class="gate-feedback tone-<?=e($tone)?>" role="status">
      <div class="gate-feedback-top"><strong><?=e($title)?></strong></div>
      <p><?=e($line)?></p>
      <?php if($s['ref']):?><small>Yêu cầu #<?=e($s['ref'])?></small><?php endif;?>
      <?php if($s['state']==='code'):?><a class="gate-cta" href="<?=linkto('restore')?>">Nhập mã và đặt mật khẩu →</a><?php endif;?>
      <?php if(in_array($s['state'],['email','code'],true)):?><div class="retry-time">Còn hiệu lực <strong role="timer" aria-live="off" data-until="<?=$s['until']?>"></strong></div><?php endif;?>
    </section>
    <?php return (string)ob_get_clean();
}
function gate_payload(PDO $db):array {
    $s=gate_status($db);
    if(!$s)return ['state'=>'','watch'=>false,'html'=>'','nonce'=>'','at'=>time()];
    return ['state'=>$s['state'],'watch'=>in_array($s['state'],['wait','pending','open_pending','code','email'],true),
        'html'=>render_gate_status($s),'nonce'=>$s['nonce'],'at'=>time()];
}
