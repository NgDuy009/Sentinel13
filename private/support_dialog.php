<?php if(!defined('SENTINEL'))exit;?>
<dialog class="help-dialog" id="help-dialog" aria-labelledby="help-title">
  <div class="help-head"><svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="m12 2 9 4v6q-1 6-9 10-8-4-9-10V6Z"/><path d="m8 12 3 3 5-6"/></svg>
    <h2 id="help-title">Hỗ trợ truy cập</h2><button type="button" class="close-help" aria-label="Đóng">×</button></div>
  <form method="post" class="form-stack" action="<?=linkto('login')?>" autocomplete="off">
    <?=token()?><input name="action" type="hidden" value="support_submit">
    <label>Tên đăng nhập<input name="support_user" required maxlength="32" pattern="[a-zA-Z0-9_]{3,32}" spellcheck="false" autocapitalize="none"></label>
    <label>Tên hiển thị trong hồ sơ<input name="support_name" maxlength="80" required placeholder="Họ tên đã đăng ký"></label>
    <label><span>Email khôi phục <small>(nếu đã xác minh)</small></span><input name="support_email" type="email" maxlength="190" placeholder="name@example.com"></label>
    <fieldset><legend>Bạn cần hỗ trợ gì?</legend>
      <label><input type="radio" name="kind" value="reset" checked>Đặt mật khẩu mới và mở khóa</label>
      <label><input type="radio" name="kind" value="unlock">Chỉ mở khóa, tôi còn nhớ mật khẩu</label>
    </fieldset>
    <button class="btn primary wide">Gửi yêu cầu</button>
  </form>
  <a class="help-code" href="<?=linkto('restore')?>">Tôi đã có mã từ quản trị viên</a>
</dialog>
