<?php if(!defined('SENTINEL'))exit;?>
<h2>Đặt mật khẩu mới</h2>
<form method="post" action="<?=linkto('restore')?>" class="form-stack" id="restore-form">
<?=token()?><input type="hidden" name="action" value="support_finish">
<label id="code-row">Mã khôi phục từ quản trị viên<input type="password" autocomplete="off" name="code" maxlength="64" required spellcheck="false"></label>
<label>Mật khẩu mới<input type="password" autocomplete="new-password" name="new_password" minlength="15" maxlength="256" required><small class="muted"><?=e(password_hint())?></small></label>
<label>Nhập lại mật khẩu<input type="password" autocomplete="new-password" name="confirm" minlength="15" maxlength="256" required></label>
<button class="btn primary wide">Đặt mật khẩu và mở khóa</button>
</form><p class="switch"><a href="<?=linkto('login')?>">Quay lại đăng nhập</a></p>
