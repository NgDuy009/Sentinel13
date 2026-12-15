<?php
if (!defined('SENTINEL') || !$isAdmin) exit;
$week=param('period')==='week';
$start=strtotime('today')-($week?6*86400:0);
$days=['from'=>date('Y-m-d',$start)];
[$series]=activity_buckets($db,$u,$start,$week?86400:3600,$week?7:24,$week?'d/m':'H');
$success=array_sum(array_column($series,1));
$failed=array_sum(array_column($series,2));
$peak=max(array_map(fn($r)=>$r[1]+$r[2],$series));
$scale=max(4,ceil($peak/4)*4);
$locked=(int)one($db,'SELECT COUNT(*) AS n FROM users WHERE enabled=1 AND permanent_locked=0 AND locked_until>?',[time()])['n'];
$people=(int)one($db,'SELECT COUNT(*) AS n FROM users')['n'];
$rows=q($db,'SELECT * FROM events ORDER BY id DESC LIMIT 6')->fetchAll();
$items=notification_rows($db,$u,'open',3);
?>
<div class="desk-title"><h1>Tổng quan</h1>
<div class="period" aria-label="Khoảng thống kê đăng nhập">
<?php foreach(['day'=>'Hôm nay','week'=>'7 ngày'] as $k=>$label):?><a href="<?=linkto('admin',['period'=>$k,'insights'=>param('insights')==='1'?'1':'0'])?>" <?=($k==='week')===$week?'aria-current="true"':''?>><?=$label?></a><?php endforeach;?></div></div>
<div class="counters">
<?php foreach([
    ['Thành công',$success,'check','mint','Đăng nhập hợp lệ',href('logs',$days+['type'=>'SUCCESS'])],
    ['Sai hoặc bị chặn',$failed,'warning','peach','Mật khẩu, 2FA, giới hạn',href('logs',$days+['group'=>'denied'])],
    ['Cần xử lý',$pending,'alerts','gold','Cảnh báo đang mở',href('alerts',['filter'=>'open'])],
    ['Đang tạm khóa',$locked,'lock','lilac','Trên '.$people.' tài khoản',href('users',['state'=>'temporary'])]
] as [$title,$number,$icon,$color,$label,$url]):?>
<a class="counter <?=$color?>" href="<?=e($url)?>"><div><span><?=e($title)?></span><i><?=ui_icon($icon)?></i></div><strong><?=$number?></strong><small><?=e($label)?></small></a>
<?php endforeach;?></div>
<a class="auto-strip" href="<?=linkto('policy')?>" title="Xem và điều chỉnh quy tắc">
<span class="auto-badge"><?=ui_icon('policy')?> Bảo vệ tự động</span>
<span>Cảnh báo <b>lần <?=warning_threshold($cfg)?></b></span><i>›</i>
<span>Khóa <b>lần <?=$cfg['lock_after']?></b> trong <?=e(seconds_label($cfg['failure_window']))?></span><i>›</i>
<span>Mở lại sau <b><?=e(seconds_label($cfg['lock_seconds']))?></b></span>
<span class="auto-link">Chính sách ↗</span></a>
<div class="monitor-grid work-first">
<article class="panel main-chart">
<div class="panel-head"><h2>Lưu lượng đăng nhập</h2><span class="muted"><?= $week?'7 ngày':'Hôm nay'?> · UTC+7</span></div>
<div class="chart-key"><span>Thành công</span><span>Sai hoặc bị chặn</span></div>
<div class="plot-scroll"><div class="plot <?=$week?'weekly':''?>">
<?php for($i=0;$i<=4;$i++):?><div class="gridline" style="bottom:<?=$i*25?>%"><span><?=$scale*$i/4?></span></div><?php endfor;?>
<?php foreach($series as $i=>[$tick,$good,$bad]):$desc=$tick.($week?'':':00').' · '.$good.' thành công, '.$bad.' sai hoặc bị chặn';?>
<div class="column" tabindex="0" aria-label="<?=e($desc)?>"><div class="tip"><?=e($desc)?></div>
<div class="bar-stack"><i style="height:<?=100*$bad/$scale?>%"></i><i style="height:<?=100*$good/$scale?>%"></i></div>
<small><?=($week||$i%3===0||$i===23)?e($tick):''?></small></div>
<?php endforeach;?></div></div>
<small class="muted">Tổng <?=$success+$failed?> lượt.</small>
</article>
<article class="panel queue"><div class="panel-head"><h2>Ưu tiên xử lý <span class="subcount"><?=$pending?></span></h2><a href="<?=linkto('alerts',['filter'=>'open'])?>">Xem tất cả →</a></div>
<?php foreach($items as $r):$level=risk_level($r['event_type']);?>
<a class="queue-item" href="<?=linkto('alerts',['id'=>$r['id']])?>"><span class="signal <?=$level?>"><?=ui_icon('warning')?></span>
<div><b><?=e(EVENT_LABELS[$r['event_type']])?></b><small><?=e($r['username'])?> · <?=$r['review_status']==='investigating'?'Đang kiểm tra · ':''?><?=e(date('d/m H:i',(int)$r['created_at']))?></small></div>
<span class="pill <?=$level==='high'?'danger':'warn'?>"><?=$level==='high'?'Cao':'Vừa'?></span><span>›</span></a>
<?php endforeach;if(!$items):?><div class="no-alert"><?=ui_icon('check')?> Không có cảnh báo đang mở.</div><?php endif;?>
<div class="queue-links"><a href="<?=linkto('alerts',['filter'=>'investigating'])?>">Đang kiểm tra</a><a href="<?=linkto('alerts',['filter'=>'closed'])?>">Đã xử lý →</a></div>
</article>
</div><article class="panel"><div class="panel-head"><h2>Sự kiện gần đây</h2><a href="<?=linkto('logs')?>">Mở nhật ký →</a></div><?php show_events($rows);?></article>
<?php if($cfg['username']==='root'):?><article class="panel"><h2>Quyền kết nối MySQL</h2><p class="muted">Ứng dụng đang dùng tài khoản root của XAMPP. Sau khi sao lưu, chạy <b>GIOI_HAN_MYSQL.bat</b> trên máy chủ để cấp tài khoản riêng cho website.</p></article><?php endif;?>
<?php $insights=param('insights')==='1';?>
<a class="btn secondary" id="insights" href="<?=linkto('admin',['period'=>$week?'week':'day','insights'=>$insights?'0':'1'])?>#insights"><?=$insights?'Thu gọn phân tích':'Xem phân tích 7 ngày và tỷ lệ bật 2FA'?> <?=ui_icon('activity')?></a>
<?php if($insights)require __DIR__.'/analytics_view.php';?>
