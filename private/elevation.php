<?php if (!defined('SENTINEL') || !$isAdmin) exit; ?>
<?php if (admin_verified($u)):?>
<div class="priv-bar"><span><?=ui_icon('check')?> Đã xác nhận quyền thao tác · <b data-until="<?=(int)$_SESSION['elevated']['until']?>"></b></span>
<form method="post"><?=token()?><input type="hidden" name="action" value="admin_end"><button class="btn secondary small-btn">Kết thúc ngay</button></form></div>
<?php else:?>
<details class="panel priv-verify"><summary><?=ui_icon('lock')?> <b>Xác nhận quyền để <?=$page==='logs'?'xuất báo cáo':($page==='support'?'duyệt hỗ trợ':($page==='users'?'quản lý tài khoản':'sửa chính sách'))?></b><span>Chỉ xem &nbsp; ›</span></summary>
<p class="muted">Xác nhận có hiệu lực 5 phút trong phiên hiện tại. Nếu vừa dùng mã 2FA, hãy chờ mã tiếp theo.</p>
<form method="post" class="form-stack inline-fields"><?=token()?><input type="hidden" name="action" value="admin_verify">
<label>Mật khẩu quản trị<input type="password" name="current_password" required autocomplete="current-password"></label>
<?php if(mfa_record($db,(int)$u['id'])):?><label>Mã 2FA hoặc mã dự phòng<input name="factor" maxlength="40" required autocomplete="one-time-code"></label><?php endif;?>
<button class="btn primary">Xác nhận quyền</button></form></details>
<?php endif;?>
