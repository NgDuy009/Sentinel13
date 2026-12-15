<?php if(!defined('SENTINEL'))exit;
require_once __DIR__.'/triage.php';
$filter=alert_return_filter(param('filter','open'));$focus=(int)param('id');
$total=$focus?1:notification_count($db,$u,$filter);
$pages=max(1,(int)ceil($total/20));$p=min($pages,max(1,(int)param('p','1')));
$rows=$focus?notification_rows($db,$u,'all',1,0,$focus):notification_rows($db,$u,$filter,20,($p-1)*20);
$statuses=['new'=>'Mới / mở lại','investigating'=>'Đang kiểm tra','resolved'=>'Đã xử lý','false_positive'=>'Cảnh báo nhầm','recognized'=>'Đây là tôi','suspect'=>'Không phải tôi']; ?>
<div class="desk-title"><h1>Cảnh báo</h1>
<?php if($focus):?><a href="<?=linkto('alerts',['filter'=>$filter])?>">← Danh sách</a><?php elseif($unread):?><form method="post" action="<?=linkto('alerts')?>"><?=token()?><input type="hidden" name="action" value="alert_read_all"><input type="hidden" name="return_filter" value="<?=e($filter)?>"><button class="btn secondary small-btn">Đánh dấu tất cả đã đọc</button></form><?php endif;?></div>
<?php if(!$focus):
$tabs=['open'=>($isAdmin?'Cần xử lý':'Cần xác nhận').' · '.$pending,'unread'=>'Chưa đọc · '.$unread];
$tabs+=$isAdmin?['investigating'=>'Đang kiểm tra','closed'=>'Đã xử lý']:['updates'=>'Từ quản trị'];
$tabs+=['history'=>'Đã đọc','all'=>'Tất cả'];
?>
<nav class="case-tabs" aria-label="Lọc cảnh báo"><?php foreach($tabs as $key=>$label):?>
<a <?=$filter===$key?'aria-current="page"':''?> href="<?=linkto('alerts',['filter'=>$key])?>"><?=e($label)?></a>
<?php endforeach;?></nav>
<?php endif;?>
<div class="case-feed">
<?php foreach($rows as $r):$ctx=null;$ids=[];if($focus)[$ctx,$ids]=alert_evidence($db,$r);
$review=review_tag((int)$r['id'],['status'=>$r['review_status'],'note'=>$r['review_note'],'reviewed_at'=>$r['reviewed_at']]);
$high=risk_level($r['event_type'])==='high';$state=$r['review_status']??'new';if(!$isAdmin&&$state==='resolved')$state='recognized'; ?>
<?php
$info=!$isAdmin&&in_array($r['event_type'],OWNER_INFO,true);
$fromAdmin=!$isAdmin&&in_array($r['event_type'],OWNER_INBOX,true);
$closed=in_array($state,['resolved','false_positive','recognized'],true);
$src=($ctx['rule_code']??'')==='REVIEW_STATUS'?(int)($ids[1]??0):0;
?>
<section class="panel case-card <?=$info?'info-card':''?>">
<div class="panel-head">
  <div><?php if($fromAdmin):?><small class="origin-label">Từ quản trị viên</small><?php endif;?>
  <h2><a href="<?=linkto('alerts',['id'=>$r['id'],'filter'=>$filter])?>"><?=e(EVENT_LABELS[$r['event_type']]??$r['event_type'])?></a></h2></div>
  <div class="hero-actions">
  <?php if(!$info):?>
    <?php if(!$closed&&$state!=='suspect'):?><span class="pill <?=$high?'danger':'warn'?>"><?=$high?'Ưu tiên cao':'Cần kiểm tra'?></span><?php endif;?>
    <span class="pill <?=$closed?'success':'info'?>"><?=e($statuses[$state]??$state)?></span>
  <?php endif;?>
  <span class="pill <?=$r['read_at']?'success':'warn'?>"><?=$r['read_at']?'Đã đọc':'Chưa đọc'?></span>
  </div>
</div>
<p><?=e(event_text($r,$isAdmin))?></p>
<small class="muted"><?php if($isAdmin):?><?=e($r['username'])?> · <?php endif;?><?=e(stamp($r['created_at']))?><?php if(!$fromAdmin):?> · <?=e(browser_label($r['client']))?><?php endif;?></small>
<?php if($info):?>
<div class="hero-actions">
  <?php if($src):?><a class="btn secondary small-btn" href="<?=linkto('alerts',['id'=>$src])?>">Xem cảnh báo gốc #<?=$src?> →</a>
  <?php elseif(!$focus):?><a class="btn secondary small-btn" href="<?=linkto('alerts',['id'=>$r['id'],'filter'=>'updates'])?>">Xem chi tiết →</a><?php endif;?>
  <?php if(!$r['read_at']):?><form method="post" action="<?=linkto('alerts')?>"><?=token()?>
    <input type="hidden" name="action" value="alert_read"><input type="hidden" name="id" value="<?=$r['id']?>">
    <input type="hidden" name="return_filter" value="<?=e($filter)?>"><button class="btn secondary small-btn">Đánh dấu đã đọc</button>
  </form><?php else:?><small class="muted">Đã đọc lúc <?=e(stamp($r['read_at']))?></small><?php endif;?>
</div></section>
<?php continue;endif;?>
<?php if($isAdmin&&($ctx['rule_code']??'')==='OWNER_REPORT'&&isset($ids[1])):?><p><a href="<?=linkto('alerts',['id'=>(int)$ids[1]])?>">Mở cảnh báo gốc #<?=(int)$ids[1]?> →</a></p><?php endif;?>
<?php if($focus):?><?php if($ctx):?><div class="evidence-grid"><div><small>Quy tắc</small><b><?=e($ctx['rule_code'])?></b></div><div><small>Khoảng quan sát</small><b><?=e(stamp($ctx['window_start']))?> – <?=e(stamp($ctx['window_end']))?></b></div><div><small>Biện pháp áp dụng</small><b><?=e($ctx['decision'])?></b></div><div><small>Hết hiệu lực</small><b><?=e(stamp($ctx['expires_at']))?></b></div></div><?php endif;?>
<?php case_trace($db,$u,$r,$ids);if($r['read_at']):?><p class="muted footnote">Đã đọc lúc <?=e(stamp($r['read_at']))?><?php if($r['reviewed_at']):?> · Cập nhật xử lý <?=e(stamp($r['reviewed_at']))?><?php endif;?></p><?php endif;?>
<?php endif;?>
<div class="hero-actions"><?php if(!$focus):?><a class="btn secondary small-btn" href="<?=linkto('alerts',['id'=>$r['id'],'filter'=>$filter])?>">Diễn biến →</a><?php endif;?><?php if(!$r['read_at']):?><form method="post" action="<?=linkto('alerts')?>"><?=token()?><input type="hidden" name="action" value="alert_read"><input type="hidden" name="id" value="<?=$r['id']?>"><input type="hidden" name="return_filter" value="<?=e($filter)?>"><button class="btn secondary small-btn">Đánh dấu đã đọc</button></form><?php endif;?><?php if($focus):?><a class="btn secondary small-btn" href="<?=linkto('logs',['case'=>$r['id']])?>">Xem <?=$ctx?count($ids).' sự kiện liên quan':'sự kiện'?> →</a><?php endif;?><?php if($isAdmin&&$r['user_id']):?><a class="btn secondary small-btn" href="<?=linkto('users',['id'=>$r['user_id']])?>">Quản lý tài khoản →</a><?php endif;if(!$isAdmin&&in_array($r['event_type'],['NEW_CLIENT','NEW_IP','RECOVERED'],true)):?><a class="btn secondary small-btn" href="<?=linkto('policy',['case'=>$r['id']])?>#sessions">Xem phiên liên quan →</a><?php endif;?></div>
<?php if($isAdmin):?><?php if(!$focus):?><details class="manage-details review-toggle"><summary>Ghi nhận xử lý</summary><?php endif;?>
<form method="post" action="<?=linkto('alerts')?>" class="form-stack case-form"><?=token()?><input type="hidden" name="action" value="alert_update"><input type="hidden" name="revision" value="<?=e($review)?>"><input type="hidden" name="return_filter" value="<?=e($filter)?>"><input type="hidden" name="id" value="<?=$r['id']?>"><label>Trạng thái<select name="status"><?php foreach(['new','investigating','resolved','false_positive'] as $k):?><option value="<?=$k?>" <?=$state===$k?'selected':''?>><?=e($statuses[$k])?></option><?php endforeach;?></select></label><label>Kết luận nội bộ (bắt buộc khi đóng)<input name="note" maxlength="240" <?=in_array($state,['resolved','false_positive'],true)?'required':''?> value="<?=e($r['review_note']??'')?>"></label><button class="btn secondary">Lưu xử lý</button></form>
<?php if($r['user_id']&&(int)$r['user_id']!==(int)$u['id']):?>
<small class="review-hint"><?=ui_icon('alerts')?> Khi đổi trạng thái, chủ tài khoản nhận thông báo. Kết luận chỉ hiển thị cho quản trị viên.</small>
<?php endif;?><?php if(!$focus):?></details><?php endif;?>
<?php else:?><?php if($focus&&in_array($r['event_type'],['CONTAIN','LOCK','MFA_FAIL','MANUAL_LOCK','PERMANENT_LOCK','DISABLE'],true)):?><p class="muted">Lần thử bị từ chối không tạo phiên đăng nhập mới. Hãy kiểm tra các phiên đã mở nếu bạn không nhận ra hoạt động.</p><?php endif;?><div class="hero-actions"><?php foreach(['recognized'=>'Đây là tôi','suspect'=>'Không phải tôi'] as $k=>$label):?><form method="post" action="<?=linkto('alerts')?>"><?=token()?><input type="hidden" name="action" value="alert_update"><input type="hidden" name="revision" value="<?=e($review)?>"><input type="hidden" name="return_filter" value="<?=e($filter)?>"><input type="hidden" name="id" value="<?=$r['id']?>"><input type="hidden" name="status" value="<?=$k?>"><button class="btn <?=$k==='suspect'?'secondary':'primary'?> small-btn"><?=e($label)?></button></form><?php endforeach;?></div><?php endif;?></section><?php endforeach;if(!$rows):?><div class="quiet-state"><span>✓</span><p>Không có cảnh báo trong phạm vi này.</p></div><?php endif;?>
<?php if(!$focus):?><div class="pagination"><span>Trang <?=$p?> / <?=$pages?></span><?php if($p>1):?><a class="btn secondary" href="<?=linkto('alerts',['filter'=>$filter,'p'=>$p-1])?>">← Trước</a><?php endif;if($p<$pages):?><a class="btn secondary" href="<?=linkto('alerts',['filter'=>$filter,'p'=>$p+1])?>">Sau →</a><?php endif;?></div><?php endif;?></div>
