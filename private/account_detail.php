<?php
if (!defined('SENTINEL')||!$isAdmin) exit;
$id=filter_var(param('id'),FILTER_VALIDATE_INT,['options'=>['min_range'=>1]]);
$r=$id?one($db,'SELECT id,role,username,display_name,email_verified_at,enabled,permanent_locked,session_version,locked_until,lock_reason,last_login FROM users WHERE id=?',[$id]):null;
?>
<a class="back" href="<?=linkto('users')?>">← Tất cả tài khoản</a>
<?php if(!$r):?><div class="notice info">Không tìm thấy tài khoản.</div><?php return;endif;
$state=account_status($r);
$evidence=lock_evidence_counts($db,[$r],time())[$id]??0;
$fail=$evidence?: (visible_failure_counts($db,[$r],time())[$id]??0);
$sessions=live_sessions($db,$r);
$hasMfa=(bool)one($db,'SELECT user_id FROM account_mfa WHERE user_id=?',[$id]);
$latest=q($db,'SELECT * FROM events WHERE user_id=? ORDER BY id DESC LIMIT 6',[$id])->fetchAll();
$snapshot=account_tag($r);
$subject=static function()use($id,$snapshot):void{?>
<?=token()?><input type="hidden" name="id" value="<?=$id?>"><input type="hidden" name="snapshot" value="<?=e($snapshot)?>">
<?php };?>
<div class="desk-title"><div><h1><?=e($r['display_name'])?></h1><small class="muted">@<?=e($r['username'])?> · <?=$r['role']==='admin'?'Quản trị viên':'Người dùng'?></small></div>
<span class="pill <?=$state==='active'?'success':'danger'?>"><?=e(ACCOUNT_STATES[$state])?><?php if($state==='temporary'):?> · <b data-until="<?=(int)$r['locked_until']?>"></b><?php endif;?></span></div>
<?php if($state!=='active'&&$r['lock_reason']):?><div class="notice info"><?=e($r['lock_reason'])?></div><?php endif;?>
<div class="facts panel">
<div><small>Phiên hoạt động</small><b><?=count($sessions)?></b></div>
<div><small><?=$evidence?'Lần sai gây khóa':'Sai trong '.e(seconds_label($cfg['failure_window']))?></small><b><?=$fail?> / <?=$evidence?:$cfg['lock_after']?></b></div>
<div><small>Xác thực hai bước</small><b><?=$hasMfa?'Đã bật':'Chưa bật'?></b></div>
<div><small>Đăng nhập gần nhất</small><b><?=e(stamp($r['last_login']))?></b></div>
</div>
<?php if($r['role']==='user'):require __DIR__.'/elevation.php';
if(admin_verified($u)):
$eligible=$r['enabled']&&!$r['permanent_locked'];
$actions=[];
if($eligible)$actions['contain']=['Khóa khẩn cấp','Thu hồi mọi phiên và tạm khóa ít nhất '.seconds_label($cfg['lock_seconds']).'.'];
if(in_array($state,['temporary','permanent'],true)) $actions['unlock']=['Mở khóa','Bỏ khóa và đặt lại bộ đếm lỗi mật khẩu.'];
if($state==='active')$actions['manual_lock']=['Tạm khóa','Chặn đăng nhập mới, giữ phiên đã mở.'];
if($eligible)$actions['admin_revoke']=['Thu hồi mọi phiên','Đăng xuất trên mọi thiết bị. Người dùng có thể đăng nhập lại.'];
if($eligible)$actions['permanent_lock']=['Khóa vô thời hạn','Thu hồi phiên và chặn đăng nhập cho tới khi được mở khóa.'];
if ($r['enabled']) $actions['disable']=['Vô hiệu hóa','Dừng mọi truy cập và thu hồi các phiên.'];
else $actions['enable']=['Kích hoạt lại','Các trạng thái khóa riêng vẫn có hiệu lực.'];
?>
<article class="panel response-box"><h2>Kiểm soát truy cập</h2>
<div class="response-grid">
<?php foreach($actions as $key=>[$label,$desc]):?>
<details class="manage-details" name="operation" data-op="<?=$key?>"><summary><?=e($label)?></summary>
<form method="post" class="form-stack" data-confirm="<?=e($label.' tài khoản @'.$r['username'].'? '.$desc)?>">
<?php $subject();?><input type="hidden" name="action" value="<?=$key?>">
<p class="muted"><?=e($desc)?></p>
<?php if($key==='manual_lock'):?><label>Thời gian<select name="minutes"><option value="5">5 phút</option><option value="15" selected>15 phút</option><option value="60">1 giờ</option><option value="1440">24 giờ</option></select></label><?php endif;?>
<label>Lý do<input name="reason" minlength="3" maxlength="180" required></label>
<button class="btn <?=$key==='contain'?'urgent':'secondary'?>">Xác nhận</button>
</form></details>
<?php endforeach;?>
<details class="manage-details" name="operation"><summary>Chỉnh sửa hồ sơ</summary>
<form method="post" class="form-stack"><?php $subject();?><input type="hidden" name="action" value="edit_user">
<label>Tên hiển thị<input name="display_name" required maxlength="80" value="<?=e($r['display_name'])?>"></label>
<button class="btn secondary">Lưu tên</button></form></details>
<details class="manage-details" name="operation"><summary>Đặt lại mật khẩu</summary>
<form method="post" class="form-stack" data-confirm="Đặt lại mật khẩu và thu hồi mọi phiên?"><?php $subject();?><input type="hidden" name="action" value="reset_password">
<label>Mật khẩu mới<input name="new_password" type="password" required maxlength="256" autocomplete="new-password"><small><?=e(password_hint())?></small></label><button class="btn secondary">Đặt lại mật khẩu</button></form></details>
</div></article>
<?php endif;else:?><a class="btn secondary" href="<?=linkto('security')?>">Bảo mật cá nhân →</a><?php endif;?>
<?php if($r['role']==='user'):
$sent=one($db,"SELECT events.*, ar.read_at, er.reviewed_at FROM events
    LEFT JOIN alert_reads ar ON ar.event_id=events.id AND ar.audience='user'
    LEFT JOIN event_reviews er ON er.event_id=events.id AND er.audience='user'
    WHERE events.user_id=? AND events.event_type IN ".notice_types_sql(OWNER_INBOX)." ORDER BY events.id DESC LIMIT 1",[$id]);
if($sent):$seen=$sent['read_at']??$sent['reviewed_at'];?>
<div class="operator-banner sent">
  <span class="operator-icon"><?=ui_icon('mail')?></span>
  <span class="operator-copy"><small>Thông báo gần nhất cho chủ tài khoản · <?=e(stamp($sent['created_at']))?></small>
    <b><?=e(EVENT_LABELS[$sent['event_type']])?></b><span><?=e(event_text($sent,false))?></span></span>
  <span class="pill <?=$seen?'success':'info'?>"><?=$seen?'Đã đọc':'Chưa đọc'?></span>
</div>
<?php endif;endif;?>
<article class="panel"><div class="panel-head"><h2>Hoạt động gần đây</h2><a href="<?=linkto('logs',['owner'=>$id])?>">Xem toàn bộ →</a></div><?php show_events($latest);?></article>
