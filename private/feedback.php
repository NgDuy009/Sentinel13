<?php
declare(strict_types=1);
if (!defined('SENTINEL')) exit;

// UI hints for this PHP session only. No lookup by username or disclosure of account state.
// The authorization decision always comes from login() and the database.
function login_hint(string $name,int $code,int $now,array $policy):?array {
    if ($code===429) return ['tone'=>'limit','until'=>$now+max(1,(int)($policy['retry']??1))];
    if ($code!==401 || !username_ok($name)) return null;
    $all=$_SESSION['login_hints']??[];
    $key=hash('sha256',$name);
    $item=$all[$key]??[];
    if (($item['until']??0)>$now) return $item;
    $hits=array_values(array_filter($item['times']??[],static fn($t)=>$t>$now-$policy['failure_window']));
    $hits[]=$now;
    $n=count($hits);
    $max=$policy['lock_after'];
    $hint=['count'=>min($n,$max),'max'=>$max,'window'=>$policy['failure_window'],'duration'=>$policy['lock_seconds'],
        'tone'=>$n>=$max?'wait':($n===warning_threshold($policy)?'warn':'error'),
        'times'=>$n>=$max?[]:$hits,'until'=>$n>=$max?$now+$policy['lock_seconds']:0];
    unset($all[$key]);
    $all[$key]=$hint;
    $_SESSION['login_hints']=array_slice($all,-8,null,true);
    return $hint;
}

function show_login_hint(array $hint):void {
    $tone=$hint['tone'];
    $n=(int)($hint['count']??0); $max=(int)($hint['max']??0);
    $title=match($tone){
        'limit'=>'Quá nhiều yêu cầu đăng nhập',
        'wait'=>'Đã đạt giới hạn đăng nhập',
        'warn'=>'Cảnh báo sắp khóa tài khoản',
        default=>'Đăng nhập chưa thành công',
    };
    $desc=match($tone){
        'limit'=>'Kết nối này đã đạt giới hạn yêu cầu. Lượt bị chặn không tính vào số lần sai mật khẩu.',
        'wait'=>'Tạm dừng đăng nhập '.seconds_label($hint['duration']).' sau '.$max.' lần không thành công.',
        'warn'=>'Sai thêm một lần có thể bị khóa '.seconds_label($hint['duration']).'.',
        default=>'Kiểm tra lại tên đăng nhập và mật khẩu.',
    };
    ?>
    <section class="gate-feedback tone-<?=e($tone)?>" data-now="<?=time()?>" aria-labelledby="gate-title">
      <div role="alert">
        <div class="gate-feedback-top">
          <svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M12 2 3 6v6q1 6 9 10 8-4 9-10V6Z"/><path d="M12 7v6m0 3v1"/></svg>
          <strong id="gate-title"><?=e($title)?></strong>
          <?php if($max):?><b><?=$n?>/<?=$max?></b><?php endif;?>
        </div>
        <p><?=e($desc)?></p>
        <?php if($max):?><div class="attempt-meter" aria-hidden="true"><?php for($i=0;$i<$max;$i++):?><i class="<?=$i<$n?'hit':''?>"></i><?php endfor;?></div>
        <?php endif;?>
      </div>
      <?php if($hint['until']):?><div class="retry-time"><span>Thử lại sau</span>
        <strong role="timer" aria-live="off" data-until="<?=(int)$hint['until']?>"></strong></div><?php endif;?>
      <?php if($tone==='wait'):?><button type="button" class="prompt-help" data-open-help>Yêu cầu hỗ trợ <span aria-hidden="true">→</span></button><?php endif;?>
    </section>
    <?php
}

// A former session may receive a one-time sign-out notice only after proof of that exact
// session, not on a public lookup or a login attempt. Never include the operator's notes.
function revoked_message(PDO $db,array $u,int $sid,string $secret,int $now):?string {
    global $cfg;
    if (!$sid||$secret===''||$u['role']!=='user') return null;
    $old=one($db,'SELECT revoked_at,login_event_id FROM sessions WHERE id=? AND user_id=? AND token_hash=? AND session_version=?
        AND revoked_at IS NOT NULL AND revoked_at>=? AND expires_at>? AND last_seen>=?',
        [$sid,$u['id'],hash('sha256',$secret),$_SESSION['version']??-1,$now-300,$now,$now-$cfg['session_idle']]);
    if (!$old) return null;
    $r=one($db,"SELECT event_type FROM events WHERE user_id=? AND id>? AND created_at BETWEEN ? AND ?
        AND event_type IN ('CONTAIN','PERMANENT_LOCK','DISABLE','ADMIN_REVOKE','RESET_PASSWORD','SESSION_REVOKE')
        ORDER BY id LIMIT 1",[$u['id'],(int)$old['login_event_id'],(int)$old['revoked_at'],(int)$old['revoked_at']+2]);
    return match($r['event_type']??''){
        'CONTAIN'=>'Quản trị viên đã khóa khẩn cấp và thu hồi phiên này.'.(account_status($u)==='temporary'?' Tạm khóa đến '.stamp((int)$u['locked_until']).'.':''),
        'PERMANENT_LOCK','DISABLE'=>'Quản trị viên đã ngừng quyền truy cập và thu hồi phiên. Liên hệ quản trị viên để được hỗ trợ.',
        'ADMIN_REVOKE'=>'Quản trị viên đã thu hồi các phiên đăng nhập. Hãy đăng nhập lại.',
        'RESET_PASSWORD'=>'Quản trị viên đã đặt lại mật khẩu. Hãy liên hệ quản trị viên để đăng nhập lại.',
        'SESSION_REVOKE'=>'Phiên này đã bị thu hồi từ thiết bị khác.',
        default=>null,
    };
}

// These are informational notices, not new incidents. Only the recipient can
// acknowledge them. They must never feed the administrators' investigation queue.
const REVIEW_EVENTS=[
    'investigating'=>'CASE_CHECK','resolved'=>'CASE_DONE','false_positive'=>'CASE_FALSE','new'=>'CASE_REOPEN'
];
const OWNER_INFO=['CASE_CHECK','CASE_DONE','CASE_FALSE','CASE_REOPEN','UNLOCK','ENABLE','ADMIN_REVOKE','RESET_PASSWORD'];
const OWNER_INBOX=['MANUAL_LOCK','PERMANENT_LOCK','CONTAIN','DISABLE',...OWNER_INFO];
const REVIEW_LABELS=['new'=>'Mở lại','investigating'=>'Đang kiểm tra','resolved'=>'Đã xử lý','false_positive'=>'Cảnh báo nhầm'];

function owner_text(string $kind,?int $until=null):string {
    return match($kind) {
        'CASE_CHECK'=>'Quản trị viên đang kiểm tra sự kiện. Bạn có thể xem lại các phiên đăng nhập.',
        'CASE_DONE'=>'Quản trị viên đã xử lý cảnh báo. Trạng thái truy cập được hiển thị riêng trong Tổng quan.',
        'CASE_FALSE'=>'Quản trị viên đã xác nhận đây là cảnh báo nhầm.',
        'CASE_REOPEN'=>'Quản trị viên đã mở lại cảnh báo để kiểm tra thêm.',
        'MANUAL_LOCK'=>'Quản trị viên đã tạm khóa đăng nhập mới'.($until?' đến '.stamp($until):'').'. Các phiên hợp lệ được giữ lại.',
        'PERMANENT_LOCK'=>'Quản trị viên đã khóa tài khoản và thu hồi các phiên. Hãy liên hệ quản trị viên.',
        'UNLOCK'=>'Quản trị viên đã mở khóa tài khoản. Các phiên đã thu hồi không được khôi phục.',
        'ENABLE'=>'Quản trị viên đã kích hoạt lại tài khoản. Các giới hạn khác vẫn được áp dụng nếu có.',
        'DISABLE'=>'Quản trị viên đã vô hiệu hóa tài khoản và thu hồi các phiên đăng nhập.',
        'ADMIN_REVOKE'=>'Quản trị viên đã thu hồi tất cả phiên đăng nhập.',
        'RESET_PASSWORD'=>'Quản trị viên đã đặt lại mật khẩu và thu hồi các phiên cũ.',
        default=>'',
    };
}

// Avoid displaying free-form operator comments in legacy event records to the owner.
function event_text(array $r,bool $admin):string {
    if (!$admin && preg_match('/^Quản trị [a-zA-Z0-9_]{3,32}: /u',$r['detail'])) {
        return owner_text($r['event_type']) ?: 'Quản trị viên đã cập nhật tài khoản.';
    }
    if (!$admin && in_array($r['event_type'],['EDIT','RESET_PASSWORD','CREATE_USER'],true))
        return owner_text($r['event_type']) ?: 'Quản trị viên đã cập nhật tài khoản.';
    return $r['detail'];
}

// The event, its read state and the admin review are committed atomically.
// Never copy internal notes, admin IP, credentials, or the private report into the message.
function review_notice(PDO $db,array $r,string $state,?array $before,int $now):?array {
    if (!$r['user_id'] || ($before['status']??'new')===$state) return null;
    $owner=one($db,"SELECT id,username,email,email_verified_at FROM users WHERE id=? AND role='user'",[$r['user_id']]);
    if (!$owner) return null;
    $source=(int)$r['id'];
    if ($r['event_type']==='SUSPICIOUS') {
        $ctx=one($db,"SELECT evidence_ids FROM event_context WHERE event_id=? AND rule_code='OWNER_REPORT'",[$source]);
        $source=(int)((json_decode($ctx['evidence_ids']??'[]',true)?:[])[0]??0);
    }
    $origin=$source?one($db,'SELECT id,event_type FROM events WHERE id=? AND user_id=?',[$source,$owner['id']]):null;
    if (!$origin || $origin['event_type']==='SUSPICIOUS') return null;
    $type=REVIEW_EVENTS[$state];
    $heading=($r['event_type']==='SUSPICIOUS'?'Báo cáo của bạn':'Cảnh báo').' #'.$source.' · '.(EVENT_LABELS[$origin['event_type']]??'Bảo mật');
    $message=$heading.'. '.owner_text($type);
    q($db,"INSERT INTO events(user_id,username,event_type,ip,client,detail,created_at) VALUES(?,?,?,'','Sentinel',?,?)",
        [$owner['id'],$owner['username'],$type,$message,$now]);
    $eid=(int)$db->lastInsertId();
    context_event($db,$eid,'REVIEW_STATUS',(int)$r['created_at'],$now,REVIEW_LABELS[$state],null,[$source]);
    return [$owner,$type,$eid,$now,null];
}

function notice_types_sql(array $types):string {
    // Names are exclusively taken from the constants above.
    if (array_diff($types,OWNER_INBOX)) throw new InvalidArgumentException('Unknown status');
    return "('".implode("','",$types)."')";
}

function owner_banner(PDO $db,array $u):string {
    if ($u['role']!=='user') return '';
    $inAlerts=param('page')==='alerts'||param('view')==='alerts';
    if ($inAlerts && param('filter')==='updates' && !param('id') && (int)param('p','1')<=1) return '';
    $latest=notification_rows($db,$u,'updates',1)[0]??null;
    if (!$latest||$latest['read_at']||($inAlerts&&(int)param('id')===(int)$latest['id'])) return '';
    $type=$latest['event_type'];
    $tone=in_array($type,['CASE_DONE','CASE_FALSE','UNLOCK','ENABLE'],true)?'done':(risk_level($type)==='high'?'critical':'check');
    $title=EVENT_LABELS[$type]??'Cập nhật tài khoản';
    $url=linkto('alerts',['id'=>$latest['id'],'filter'=>'updates']);
    return '<a class="operator-banner '.$tone.'" data-update-id="'.(int)$latest['id'].'" href="'.$url.'">'.
        '<span class="operator-icon">'.ui_icon('security').'</span><span class="operator-copy"><small>Thông báo từ quản trị viên · '.e(stamp($latest['created_at'])).'</small>'.
        '<b>'.e($title).'</b><span>'.e(event_text($latest,false)).'</span></span><strong>Xem chi tiết →</strong></a>';
}

// A lock ends the rolling failure series. Retain its evidence for the account detail
// even when an operator extends it or escalates the lock, without reusing it for enforcement.
function lock_evidence_counts(PDO $db,array $rows,int $now):array {
    $ids=[];
    foreach ($rows as $row) {
        if ((int)$row['locked_until']>$now && $row['enabled'] && !$row['permanent_locked']) $ids[]=(int)$row['id'];
    }
    if (!$ids) return [];
    $marks=implode(',',array_fill(0,count($ids),'?'));
    $locks=q($db,"SELECT e.user_id,c.evidence_ids FROM events e JOIN event_context c ON c.event_id=e.id
        WHERE e.user_id IN ($marks) AND e.event_type='LOCK' AND c.rule_code='ACCOUNT_LOCK' AND c.expires_at>?
        AND NOT EXISTS (SELECT 1 FROM events b WHERE b.user_id=e.user_id AND b.id>e.id
            AND b.event_type IN ('LOCK','SUCCESS','UNLOCK','PASSWORD','RESET_SELF','RESET_PASSWORD','MANUAL_LOCK'))",
        [...$ids,$now]);
    $counts=[];
    foreach ($locks as $lock) {
        $evidence=json_decode($lock['evidence_ids']??'[]',true);
        if (is_array($evidence) && $evidence) $counts[(int)$lock['user_id']]=count($evidence);
    }
    return $counts;
}
