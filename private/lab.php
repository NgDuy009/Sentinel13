<?php
if (!defined('SENTINEL') || !$isAdmin) exit;
require_once __DIR__.'/simulation.php';
$cases=fixtures($cfg);
$selected=array_key_exists(param('scenario'),$cases)?param('scenario'):'lock';
[$name,$story,$steps,$lesson]=$cases[$selected];
$timeline=simulate($cfg,$steps);
?>
<div class="page-head lab-heading"><div class="eyebrow">MÔ PHỎNG CỤC BỘ</div>
<h1>Phòng <em>mô phỏng</em></h1>
<p class="muted">Chọn một tình huống để xem quyết định của hệ thống theo từng mốc thời gian.</p></div>
<div class="lab-grid">
<article class="panel scenarios"><h2>Tình huống</h2>
<?php $num=0;foreach($cases as $key=>$item):?>
<a href="<?=linkto('lab',['scenario'=>$key])?>#timeline" <?=$key===$selected?'aria-current="true"':''?>><span><?=sprintf('%02d',++$num)?></span><div><b><?=e($item[0])?></b><small><?=e($item[1])?></small></div>›</a>
<?php endforeach;?>
<p class="muted">Chỉ tính trên dữ liệu mẫu. Không gửi yêu cầu đăng nhập, ghi sự kiện hay khóa tài khoản thật.</p></article>
<article class="panel" id="timeline">
<div class="panel-head"><div><div class="eyebrow">TÀI KHOẢN MẪU &nbsp; / &nbsp; DEMO_13</div><h2><?=e($story)?></h2></div><span class="pill info">Mô phỏng</span></div>
<div class="lab-rules"><span>Khóa sau <b><?=$cfg['lock_after']?> lần sai / <?=$cfg['failure_window']?>s</b></span><span>Giới hạn <b><?=$cfg['rate_max']?> lượt / <?=$cfg['rate_window']?>s / IP</b></span></div>
<ol class="trace">
<?php foreach ($timeline as [$sec,$ip,$input,$errors,$effect,$tone]):?>
<li class="trace-<?=$tone?>"><time><?=sprintf('+%02d:%02d',intdiv($sec,60),$sec%60)?></time><i></i><div><b><?=e($input)?></b><small>IP <?=$ip?> · Bộ đếm sai <?=$errors?> / <?=$cfg['lock_after']?></small></div><strong><?=e($effect)?></strong></li>
<?php endforeach;?>
</ol>
<div class="lesson"><b>Giải thích kết quả</b><p><?=e($lesson)?></p></div>
<small class="muted">Thời gian tính bằng phút và giây. Bước đúng giả định đã qua 2FA nếu có. Mô hình rút gọn dùng ngưỡng hiện tại.</small>
</article>
</div>
