<?php
declare(strict_types=1);
if (!defined('SENTINEL')) exit;

// A signed snapshot prevents an old tab from silently undoing a newer decision.
function decision_tag(string $kind, int $id, array $values): string {
    return hash_hmac('sha256',json_encode([$kind,$id,$values],JSON_THROW_ON_ERROR),$_SESSION['session_secret']);
}
function account_tag(array $r): string {
    return decision_tag('account',(int)$r['id'],[
        (int)$r['session_version'],(int)$r['locked_until'],account_status($r),
        (int)$r['enabled'],(int)$r['permanent_locked'],(string)$r['display_name'],
        (string)$r['lock_reason'],(int)$r['last_login']
    ]);
}
function review_tag(int $id, ?array $r): string {
    return decision_tag('review',$id,[$r['status']??'', $r['note']??'',(int)($r['reviewed_at']??0)]);
}
final class DecisionChanged extends RuntimeException {}
function verify_target(array $target): void {
    if (!hash_equals(account_tag($target),inp('snapshot'))) throw new DecisionChanged();
}

// Emergency response is deliberately separate from normal, non-disruptive lockout.
function contain_account(PDO $db,array $actor,int $uid,string $reason,string $snapshot):bool {
    global $cfg;
    $reason=trim($reason);
    if ($actor['role']!=='admin'||!admin_verified($actor)||!preg_match('/^.{3,180}$/uD',$reason)) return false;
    $db->beginTransaction();
    try {
        assert_admin_write($db,$actor);
        $r=one($db,"SELECT * FROM users WHERE id=? AND role='user' FOR UPDATE",[$uid]);
        if (!$r || !$r['enabled'] || $r['permanent_locked']) { $db->rollBack();return false; }
        if (!hash_equals(account_tag($r),$snapshot)) throw new DecisionChanged();
        $now=time(); $until=max((int)$r['locked_until'],$now+(int)$cfg['lock_seconds']);
        revoke_all_rows($db,$uid);
        q($db,'UPDATE users SET locked_until=?,lock_reason=?,session_version=session_version+1 WHERE id=?',
            [$until,$reason,$uid]);
        $after=one($db,'SELECT * FROM users WHERE id=?',[$uid]);
        $id=event($db,'CONTAIN',$r,'','Quản trị viên đã thu hồi tất cả phiên và tạm khóa đến '.stamp($until),$now);
        context_event($db,$id,'EMERGENCY_LOCK',$now,$now,'Thu hồi mọi phiên và tạm chặn đăng nhập mới',$until);
        audit_admin($db,$actor,'CONTAIN',$uid,$reason,state_snapshot($r),state_snapshot($after));
        $db->commit();
    } catch (Throwable $e) {
        if ($db->inTransaction()) $db->rollBack();
        throw $e;
    }
    notify_security($r,'CONTAIN',$id,$now,$until);
    return true;
}

// Priority orders the queue only. It never changes an account's access.
function priority_sql(): string {
    $types=array_filter(ALERT_TYPES,static fn($v)=>risk_level($v)==='high');
    return "CASE WHEN events.event_type='SUSPICIOUS' THEN 0 WHEN events.event_type IN ('".
        implode("','",$types)."') THEN 1 ELSE 2 END, ";
}

function policy_tag(array $source):string {
    $values=[];
    foreach(POLICY_FIELDS as $key=>$_) $values[$key]=(int)$source[$key];
    return decision_tag('policy',0,$values);
}
