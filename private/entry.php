<?php if(!defined('SENTINEL'))exit; ?>
<main class="gate">
<section class="gate-art"><?=brand()?><div class="visual" aria-hidden="true"><img width="560" height="560" src="assets/identity.svg" alt=""></div></section>
<section class="gate-screen"><div class="gate-form">
<?php alerts($error,$notice); ?>
<?php if($conn_error):?><h2>Kết nối dữ liệu</h2><p class="muted">Kiểm tra cấu hình trước khi tiếp tục. Dữ liệu hiện có được giữ nguyên.</p><a href="index.php" class="btn primary wide">Thử kết nối lại</a>
<?php elseif (in_array($page,['forgot','reset'],true)||($page==='login'&&!empty($_SESSION['pending_login']))):require __DIR__.'/recovery_view.php';?>
<?php else:$setup=$page==='setup';$login=$page==='login';?>
<h1><?=$setup?'Tạo quản trị viên':($login?'Đăng nhập':'Tạo tài khoản')?></h1>
<?php if($setup):?><p class="muted">Chỉ thực hiện khi cài mới. Nếu đã có tài khoản, hãy kiểm tra kết nối cơ sở dữ liệu.</p><?php endif;?>
<form method="post" action="<?=linkto($page)?>" class="form-stack"><?=token()?>
<input type="hidden" name="action" value="<?=e($setup?'install':$page)?>">
<?php if ($page==='register'):?><label>Tên hiển thị<input name="display_name" required maxlength="80" placeholder="Tên hiển thị" autocomplete="name"></label><?php endif;?>
<label>Tên đăng nhập<input name="username" autofocus required maxlength="32" pattern="[a-zA-Z0-9_]{3,32}" title="3–32 ký tự gồm chữ cái không dấu, chữ số hoặc dấu gạch dưới" placeholder="<?=$login?'Tên tài khoản':'3–32 ký tự, gồm a–z, 0–9 hoặc _'?>" autocomplete="username" autocapitalize="none" spellcheck="false"></label>
<label>Mật khẩu<div class="password-wrap"><input id="password" name="password" type="password" required maxlength="256" placeholder="<?=$login?'Mật khẩu':'Từ 15 ký tự'?>" autocomplete="<?=$login?'current-password':'new-password'?>"><button type="button" class="reveal" data-reveal="password" aria-label="Hiện mật khẩu" aria-pressed="false"><svg viewBox="0 0 24 24" stroke="currentColor" fill="none" stroke-width="1.7" aria-hidden="true"><path d="M2 12Q12-3 22 12Q12 27 2 12Z"/><circle cx="12" cy="12" r="3"/><path class="slash" d="m3 3 18 18"/></svg></button></div></label>
<?php if(!$login):?><small class="muted"><?=e(password_hint())?></small><label>Xác nhận mật khẩu<input name="confirm" type="password" required maxlength="256" autocomplete="new-password"></label>
<?php else:?><a class="forgot-link" href="<?=linkto('forgot')?>">Quên mật khẩu?</a><?php endif;?>
<button class="btn primary wide"><?=$setup?'Khởi tạo hệ thống':($login?'Đăng nhập':'Tạo tài khoản')?></button>
</form>
<?php if (!$setup):?><p class="switch"><?=$login?'Chưa có tài khoản?':'Đã có tài khoản?'?> <a href="<?=linkto($login?'register':'login')?>"><?=$login?'Đăng ký':'Đăng nhập'?></a></p>
<?php endif;?>
<?php endif;?>
</div></section></main>
