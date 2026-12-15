<?php
declare(strict_types=1);
if (!defined('SENTINEL')) exit;

const FACTOR_FAILURES = 5;
const FACTOR_WINDOW = 300;

function warning_threshold(array $cfg): int {
    return max(1,(int)$cfg['lock_after']-1);
}
function seconds_label(int $seconds): string {
    return $seconds%60===0 ? intdiv($seconds,60).' phút' : $seconds.' giây';
}

// Only dispatch after the login transaction commits. Mail cannot undo a decision.
function notify_security(array $u,string $type,int $eventId,int $at,?int $until): bool {
    global $cfg;
    if (empty($u['email_verified_at']) || empty($u['email']) || !email_ok($u['email'])
        || ($cfg['mail_mode']??'disabled')==='disabled') return false;
    $reason=match($type) {
        'PRELOCK'=>'Có nhiều lần sai mật khẩu. Tài khoản sắp đạt ngưỡng tạm khóa.',
        'CONTAIN'=>'Quản trị viên đã khóa khẩn cấp và thu hồi các phiên. Đăng nhập lại sau '.stamp($until).'.',
        'LOCK'=>'Tạm khóa đăng nhập mới đến '.stamp($until).'.',
        'MFA_PAUSE'=>'Tạm dừng xác minh bước hai đến '.stamp($until).'.',
        default=>owner_text($type,$until),
    };
    if ($reason==='') return false;
    try {
        $body="Cảnh báo #".$eventId." · ".stamp($at)." (UTC+7)\n".$reason
            ."\nNếu không nhận ra hoạt động, hãy mở Sentinel trực tiếp, kiểm tra các phiên và đổi mật khẩu. Không chia sẻ mã xác thực.";
        $ok=@deliver_mail($u['email'],'Sentinel - Security alert',$body);
        if (!$ok) error_log('Sentinel notification unavailable for event #'.$eventId);
        return $ok;
    } catch (Throwable $e) {
        error_log('Sentinel notification failed for event #'.$eventId);
        return false;
    }
}

// Caller holds the account row FOR UPDATE. All timestamps share the same decision clock.
function record_password_failure(PDO $db,array $u,int $now): ?array {
    global $cfg;
    [$start,$count]=failure_window_state($db,$u,$now);
    ++$count;
    $until=lock_deadline($count,$now,$cfg);
    $reason=$until?'Sai mật khẩu '.$count.' lần trong '.$cfg['failure_window'].' giây':'';
    q($db,'UPDATE users SET failed_count=?,first_failure=?,locked_until=?,lock_reason=? WHERE id=?',
        [$count,$start,$until,$reason,$u['id']]);
    $failure=event($db,'FAIL',$u,'','Sai mật khẩu (lần '.$count.')',$now);
    detect_multi($db);
    if ($count>=3) detect_sources($db,$u,$now,$start);
    if ($until) {
        $id=event($db,'LOCK',$u,'',$reason.'. Tạm khóa đến '.stamp($until),$now);
        $ids=failure_evidence($db,$u,$start,$now,$id);
        context_event($db,$id,'ACCOUNT_LOCK',$start,$now,'Chặn đăng nhập mới, giữ phiên hợp lệ',$until,$ids);
        return ['LOCK',$id,$now,$until];
    }
    if ($count!==warning_threshold($cfg)) return null;
    $ids=failure_evidence($db,$u,$start,$now,$failure+1);
    // One early warning per overlapping failure chain. A successful login resets the chain.
    if (one($db,"SELECT id FROM events WHERE user_id=? AND event_type='PRELOCK' AND id>? LIMIT 1",
        [$u['id'],$ids[0]??$failure])) return null;
    $msg='Đã sai '.$count.'/'.$cfg['lock_after'].' lần trong '.seconds_label($cfg['failure_window'])
        .'. Nếu thêm một lần sai khi các lỗi này còn hiệu lực, hệ thống sẽ tạm khóa.';
    $id=event($db,'PRELOCK',$u,'',$msg,$now);
    context_event($db,$id,'BEFORE_LOCK',$start,$now,'Cảnh báo sớm. Kiểm tra hoạt động của chủ tài khoản.',null,$ids);
    return ['PRELOCK',$id,$now,null];
}

function factor_pause_until(PDO $db,int $uid,int $now): int {
    $row=one($db,"SELECT c.expires_at FROM events e JOIN event_context c ON c.event_id=e.id
        WHERE e.user_id=? AND e.event_type='MFA_PAUSE' AND e.created_at>? AND c.expires_at>?
        ORDER BY e.id DESC LIMIT 1",[$uid,$now-FACTOR_WINDOW,$now]);
    return (int)($row['expires_at']??0);
}

// Failed second factors are counted per account, across separate browser challenges.
function record_factor_failure(PDO $db,array $u,int $now): ?array {
    $id=event($db,'MFA_FAIL',$u,'','Mã xác thực bổ sung không hợp lệ',$now);
    context_event($db,$id,'MFA_INVALID',$now,$now,'Từ chối cấp phiên',null);
    $rows=q($db,"SELECT id,created_at FROM events WHERE user_id=? AND event_type='MFA_FAIL'
        AND created_at>? AND created_at<=? AND id>COALESCE((SELECT MAX(id) FROM events
        WHERE user_id=? AND event_type IN ('SUCCESS','MFA_PAUSE','MFA_OFF','MFA_ON')),0)
        ORDER BY id DESC LIMIT 5",[$u['id'],$now-FACTOR_WINDOW,$now,$u['id']])->fetchAll();
    if (count($rows)<FACTOR_FAILURES) return null;
    $until=$now+FACTOR_WINDOW;
    $id=event($db,'MFA_PAUSE',$u,'','Sai 5 mã trong 5 phút. Tạm dừng bước hai đến '.stamp($until),$now);
    context_event($db,$id,'FACTOR_COOLDOWN',(int)end($rows)['created_at'],$now,
        'Tạm dừng bước hai 5 phút trên mọi trình duyệt. Giữ các phiên đã xác minh.',$until,
        array_reverse(array_column($rows,'id')));
    return ['MFA_PAUSE',$id,$now,$until];
}

function complete_mfa(PDO $db,string $factor): array {
    $p=$_SESSION['pending_login']??null;
    if (!$p || $p['expires']<=time() || $p['tries']>=5) {
        unset($_SESSION['pending_login']);
        return [false,'Phiên xác minh đã hết hạn. Đăng nhập lại.',401];
    }
    if (!action_limit($db,'mfa:ip:'.client_ip(),30,60) || !action_limit($db,'mfa:user:'.$p['uid'],10,300))
        return [false,'Quá nhiều yêu cầu xác thực bổ sung. Thử lại sau.',429];
    ++$_SESSION['pending_login']['tries'];
    $db->beginTransaction();
    try {
        $u=one($db,'SELECT * FROM users WHERE id=? FOR UPDATE',[$p['uid']]);
        $now=time();
        if (!$u || $p['expires']<=$now || account_status($u)!=='active' || (int)$u['session_version']!==$p['version']
            || !($m=mfa_record($db,(int)$u['id'],true))) {
            $db->rollBack();unset($_SESSION['pending_login']);
            return [false,'Phiên xác minh không còn hợp lệ.',401];
        }
        if ($until=factor_pause_until($db,(int)$u['id'],$now)) {
            $db->rollBack();unset($_SESSION['pending_login']);
            return [false,'Tạm dừng bước hai đến '.stamp($until).'. Hãy đăng nhập lại sau.',429];
        }
        if (!mfa_consume($db,$u,$m,$factor)) {
            $pause=record_factor_failure($db,$u,$now);
            $db->commit();
            if ($pause || $_SESSION['pending_login']['tries']>=5) unset($_SESSION['pending_login']);
            if ($pause) {
                notify_security($u,...$pause);
                return [false,'Sai nhiều mã. Tạm dừng bước hai đến '.stamp($pause[3]).'.',429];
            }
            return [false,'Mã không hợp lệ hoặc đã được dùng. Kiểm tra mã mới.',401];
        }
        return finish_login($db,$u,$now);
    } catch(Throwable $e) {
        if ($db->inTransaction()) $db->rollBack();
        throw $e;
    }
}
