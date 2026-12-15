<?php
if(!defined('SENTINEL')||!$isAdmin)exit;
if(!support_available($db)){echo '<div class="notice info">Chạy BAT_DAU.bat để cập nhật chức năng hỗ trợ.</div>';return;}
$now=time();$open=support_count($db);$history=param('filter')==='history';
$active="status='pending' AND expires_at>?";
$where=$history?"NOT ($active)":$active;
$total=$history?(int)one($db,"SELECT COUNT(*) n FROM support_requests WHERE $where",[$now])['n']:$open;
$pages=max(1,(int)ceil($total/15));$next=min($pages,max(1,(int)param('p')));
$queue=q($db,"SELECT * FROM support_requests WHERE $where ORDER BY id DESC LIMIT 15 OFFSET ".(($next-1)*15),[$now])->fetchAll();
$people=array_values(array_unique(array_filter(array_column($queue,'user_id'))));$profiles=[];
if($people){
    $marks=implode(',',array_fill(0,count($people),'?'));
    foreach(q($db,"SELECT id,username,display_name,role,enabled,permanent_locked,locked_until,lock_reason,session_version,last_login,email,email_verified_at FROM users WHERE id IN ($marks) AND role='user'",$people) as $person)$profiles[$person['id']]=$person;
}
$verified=admin_verified($u);
$labels=['pending'=>'Chờ duyệt','unlocked'=>'Đã mở khóa','declined'=>'Đã từ chối','code'=>'Đã cấp mã','email'=>'Đã gửi liên kết','expired'=>'Hết hiệu lực','failed'=>'Lỗi gửi thư','done'=>'Đã đặt mật khẩu'];
?>
<div class="desk-title"><h1>Hỗ trợ truy cập</h1></div>
<nav class="case-tabs" aria-label="Lọc yêu cầu">
<a <?=$history?'':'aria-current="page"'?> href="<?=linkto('support')?>">Chờ duyệt · <?=$open?></a>
<a <?=$history?'aria-current="page"':''?> href="<?=linkto('support',['filter'=>'history'])?>">Lịch sử xử lý</a>
</nav>
<?php if(!$history&&$queue)require __DIR__.'/elevation.php';?>
<div class="case-feed">
<?php foreach($queue as $t):
$person=$profiles[$t['user_id']]??null;
$status=$t['expires_at']<=$now&&in_array($t['status'],['email','code','pending'],true)?'expired':$t['status'];
$reset=$t['kind']==='reset';$mail=!empty($person['email_verified_at']);
$can=$person && support_matches($t,$person) && ($reset?($mail||$cfg['local_only']):account_status($person)==='temporary');
?>
<article class="panel help-case">
<div class="panel-head"><div><small class="muted">#<?=e($t['ref'])?> · <?=e(stamp($t['created_at']))?></small>
<h2><?=$reset?'Đặt mật khẩu và mở khóa':'Chỉ mở khóa'?></h2></div>
<span class="pill <?=$status==='pending'?'warn':'info'?>"><?=e($labels[$status]??'Đã đóng')?></span></div>
<?php if($person):?><a href="<?=linkto('users',['id'=>$person['id']])?>">@<?=e($person['username'])?></a> · <?=e(ACCOUNT_STATES[account_status($person)])?>
<?php else:?>Không tìm thấy hồ sơ người dùng phù hợp.<?php endif;?>
<?php if(!$history&&$verified):?>
<div class="help-compare">
<div><small>Thông tin cung cấp</small><b><?=e($t['supplied_name'])?></b><span><?=e($t['email_hint']?:'Không cung cấp email')?></span></div>
<div><small>Hồ sơ lưu trên hệ thống</small><b><?=e($person['display_name']??'Không có hồ sơ')?></b><span><?=e($mail?mask_email($person['email']):'Chưa xác minh email')?></span></div>
</div>
<?php if(!$can):?><p class="muted"><?=($person&&support_matches($t,$person)&&!$reset)?'Hiện không có khóa tạm thời.':'Hồ sơ chưa khớp hoặc không đủ điều kiện khôi phục.'?></p>
<?php else:?><p class="support-ok"><?=ui_icon('check')?> <?=$mail?'Khớp tên và email đã xác minh.':'Khớp tên hiển thị. Cần xác minh trực tiếp.'?></p><?php endif;?>
<div class="hero-actions">
<?php foreach(($can?[$t['kind'],'decline']:['decline']) as $choice):
$decline=$choice==='decline';$direct=!$decline&&(!$reset||!$mail);
$label=$decline?'Từ chối':(!$reset?'Duyệt mở khóa':($mail?'Gửi liên kết đặt mật khẩu':'Cấp mã dùng một lần'));?>
<form class="help-decision" method="post" action="<?=linkto('support')?>" data-confirm="<?=e($label.' cho yêu cầu #'.$t['ref'].'?')?>">
<?=token()?><input type="hidden" name="action" value="support_decide"><input type="hidden" name="ticket" value="<?=(int)$t['id']?>">
<input type="hidden" name="decision" value="<?=e($choice)?>"><input type="hidden" name="snapshot" value="<?=e(support_stamp($t,$person))?>">
<?php if($direct):?><label><input type="checkbox" value="yes" name="verified" required>Tôi đã xác minh chủ tài khoản qua kênh độc lập.</label><?php endif;?>
<button class="btn <?=$decline?'secondary':'primary'?>"><?=e($label)?></button>
</form>
<?php endforeach;?>
</div>
<?php endif;?>
</article>
<?php endforeach;if(!$queue):?><div class="panel empty">Chưa có yêu cầu trong mục này.</div><?php endif;?>
</div>
<?php if($pages>1):?><div class="pagination">
<?php foreach([$next-1=>'← Trước',$next+1=>'Sau →'] as $to=>$dir)if($to>0&&$to<=$pages):?><a href="<?=linkto('support',['filter'=>$history?'history':'open','p'=>$to])?>"><?=$dir?></a><?php endif;?>
</div><?php endif;?>
