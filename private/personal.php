<?php
if(!defined('SENTINEL')||$isAdmin)exit;
$uid=(int)$u['id'];$locked=(int)$u['locked_until']>time();
$deviceList=live_sessions($db,$u);
$hasMfa=(bool)one($db,'SELECT user_id FROM account_mfa WHERE user_id=?',[$uid]);
$failed=visible_failure_counts($db,[$u],time())[$uid]??0;
$items=notification_rows($db,$u,'open',3);
$latest=q($db,"SELECT * FROM events WHERE user_id=? AND event_type IN ('SUCCESS','FAIL','BLOCKED','MFA_FAIL','RATE_BLOCK') ORDER BY id DESC LIMIT 5",[$uid])->fetchAll();
$mine=null;foreach($deviceList as $s)if((int)$s['id']===(int)$_SESSION['sid'])$mine=$s;
$checks=[
    ['mfa','Xác thực hai bước',$hasMfa,'Bật 2FA','Đã bật','security'],
    ['email','Email khôi phục',!empty($u['email_verified_at']),'Xác minh','Đã xác minh','mail'],
    ['sessions','Phiên đăng nhập',true,'',count($deviceList).' phiên','monitor']
];?>
<div class="desk-title personal-title"><h1>Chào <?=e($u['display_name'])?></h1>
<span class="personal-status"><span class="pill <?=$locked?'danger':'success'?>"><?=$locked?'Đang tạm khóa':'Tài khoản hoạt động'?></span></span></div>
<div class="user-board">
<article class="panel user-alerts">
<div class="panel-head"><h2>Cần xác nhận <span class="subcount"><?=$pending?></span></h2><a href="<?=linkto('alerts',['filter'=>'open'])?>">Tất cả →</a></div>
<?php foreach($items as $r):?>
<a class="personal-row" href="<?=linkto('alerts',['id'=>$r['id'],'filter'=>'open'])?>">
<span class="signal <?=risk_level($r['event_type'])?>"><?=ui_icon('warning')?></span>
<div><b><?=e(EVENT_LABELS[$r['event_type']])?></b><small><?=e(date('d/m · H:i',(int)$r['created_at']))?> · <?=e(browser_label($r['client']))?></small></div><span>›</span></a>
<?php endforeach;if(!$items):?><div class="calm"><?=ui_icon('security')?><div><b>Không có cảnh báo cần xác nhận</b><p class="muted">Bạn có thể xem lại các lần truy cập trong lịch sử.</p></div></div><?php endif;?>
<?php if($failed>0&&!$locked):?><a class="attempts" href="<?=linkto('logs',['type'=>'FAIL'])?>"><span>Sai mật khẩu trong <?=e(seconds_label($cfg['failure_window']))?></span><b><?=$failed?> / <?=$cfg['lock_after']?></b></a><?php endif;?>
</article>
<article class="panel checks"><div class="panel-head"><h2>Bảo mật tài khoản</h2><a href="<?=linkto('profile')?>">Đổi mật khẩu →</a></div>
<?php foreach($checks as [$anchor,$name,$ok,$todo,$done,$icon]):?>
<a class="personal-row" href="<?=linkto('policy')?>#<?=$anchor?>"><?=ui_icon($icon)?><span><?=e($name)?></span><b class="<?=$ok?'set':'todo'?>"><?=e($ok?$done:$todo)?> ›</b></a>
<?php endforeach;?></article>
</div>
<?php if($mine):?><div class="current-device"><?=ui_icon('monitor')?><b>Phiên này</b><span><?=e(browser_label($mine['client']))?></span><span><?=e(mask_ip($mine['ip'],false))?></span><span>Từ <?=e(stamp($mine['created_at']))?></span><a href="<?=linkto('policy')?>#sessions">Quản lý phiên →</a></div><?php endif;?>
<article class="panel"><div class="panel-head"><h2>Lịch sử đăng nhập</h2><a href="<?=linkto('logs')?>">Xem tất cả →</a></div><?php show_events($latest);?></article>
