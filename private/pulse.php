<?php
declare(strict_types=1);
if (!defined('SENTINEL')) exit;

// Receipt and review changes need to invalidate the notification badge even without new events.
function inbox_key(array $actor): string {
    return $actor['role']==='admin' ? 'inbox_admin' : 'inbox_u'.(int)$actor['id'];
}
function inbox_changed(PDO $db,array $actor): void {
    q($db,'INSERT INTO security_settings(name,value) VALUES(?,1)
        ON DUPLICATE KEY UPDATE value=IF(value>=4294967294,1,value+1)',[inbox_key($actor)]);
}

function session_deadline(PDO $db,array $u): int {
    global $cfg;
    $row=one($db,'SELECT last_seen,expires_at FROM sessions WHERE id=? AND user_id=? AND revoked_at IS NULL',
        [(int)($_SESSION['sid']??0),$u['id']]);
    return $row ? min((int)$row['expires_at'],(int)$row['last_seen']+$cfg['session_idle']+1) : 0;
}

// Opaque, session-bound change detector. Always re-check authorization first.
// A periodic rebuild also covers CLI cleanup or changes from outside this application.
function pulse_tag(PDO $db,array $u,string $view,int $now): string {
    global $cfg;
    $admin=$u['role']==='admin';
    $args=[inbox_key($u)];
    $high=$admin?'(SELECT MAX(id) FROM events)':'(SELECT MAX(id) FROM events WHERE user_id=?)';
    if (!$admin) $args[]=$u['id'];
    $audit=$admin?'(SELECT MAX(id) FROM admin_audit_logs)':'0';
    $meta=one($db,"SELECT (SELECT value FROM security_settings WHERE name=?) AS inbox,
        $high AS latest, $audit AS audit_id",$args);
    $filters=[];
    foreach(['p','insights','owner','filter','id','case','event','risk','type','search','from','to','state','period','group','scenario'] as $k)
        $filters[$k]=param($k);
    $key=[$u['id'],$u['role'],$view,$filters,$meta,admin_verified($u),$u['locked_until']>$now,
        array_intersect_key($cfg,POLICY_FIELDS),date('Ymd',$now),intdiv($now,15)];
    return hash_hmac('sha256',serialize($key),$_SESSION['session_secret']);
}

function active_signals(PDO $db,array $u,int $now):array {
    global $cfg;
    $admin=$u['role']==='admin';
    $bound=$admin?'':' AND u.id=?';
    $own=$admin?[]:[$u['id']];
    $locks=q($db,"SELECT u.id,u.username,u.locked_until FROM users u WHERE u.enabled=1 AND u.permanent_locked=0
         AND u.locked_until>? $bound ORDER BY u.locked_until,u.id LIMIT 4",array_merge([$now],$own))->fetchAll();
    $out=[];
    foreach ($locks as $row) $out[]=['lock',$row['username'],'Tạm khóa đăng nhập mới',(int)$row['locked_until'],0,(int)$row['id']];
    $paused=q($db,"SELECT e.id,u.username,c.expires_at FROM events e JOIN event_context c ON c.event_id=e.id
        JOIN users u ON u.id=e.user_id WHERE e.event_type='MFA_PAUSE' AND e.created_at>? AND c.expires_at>?
        AND u.enabled=1 AND u.permanent_locked=0 $bound ORDER BY e.id DESC LIMIT 3",
        array_merge([$now-FACTOR_WINDOW,$now],$own))->fetchAll();
    foreach ($paused as $row) $out[]=['lock',$row['username'],'Tạm dừng bước hai',(int)$row['expires_at'],(int)$row['id'],0];
    // Use actual rolling evidence, never the historical users.failed_count after a window expires.
    $warnings=q($db,"SELECT u.id,u.username,COUNT(*) AS n,MIN(e.created_at) AS first_at FROM events e
        JOIN users u ON u.id=e.user_id WHERE e.event_type='FAIL' AND e.created_at>? AND e.created_at<=?
        AND u.enabled=1 AND u.permanent_locked=0 AND u.locked_until<=? $bound
        AND e.id>COALESCE((SELECT MAX(b.id) FROM events b WHERE b.user_id=e.user_id AND b.event_type IN
        ('SUCCESS','LOCK','UNLOCK','CONTAIN','MANUAL_LOCK','PASSWORD','RESET_SELF','RESET_PASSWORD')),0)
        GROUP BY u.id,u.username HAVING COUNT(*)>=? ORDER BY MAX(e.id) DESC LIMIT 4",
        array_merge([$now-$cfg['failure_window'],$now,$now],$own,[warning_threshold($cfg)]))->fetchAll();
    foreach ($warnings as $row) $out[]=['warn',$row['username'],'Sai '.$row['n'].'/'.$cfg['lock_after'].' lần · Sắp khóa',
        (int)$row['first_at']+$cfg['failure_window'],0,(int)$row['id']];
    return $out;
}

function signal_html(PDO $db,array $u,int $now):string {
    require_once __DIR__.'/ui_helpers.php';
    $signals=active_signals($db,$u,$now);
    if (!$signals) return owner_banner($db,$u);
    $admin=$u['role']==='admin';
    ob_start();
    foreach ($signals as [$tone,$name,$description,$expires,$alert,$targetId]) {
        $dest=$alert ? href('alerts',['id'=>$alert]) : ($admin ? href('users',['id'=>$targetId]) : href('alerts',['filter'=>'all']));
        ?>
        <a class="alarm alarm-<?=$tone?>" href="<?=e($dest)?>">
        <?=ui_icon($tone==='lock'?'lock':'warning')?>
        <span><b><?=e($admin?$name:'Tài khoản của bạn')?></b> · <?=e($description)?></span>
        <small><?=$tone==='warn'?'Lần sai đầu hết hiệu lực sau':'Còn'?> <strong data-until="<?=$expires?>"></strong> &nbsp;›</small></a>
        <?php
    }
    return (string)ob_get_clean().owner_banner($db,$u);
}
