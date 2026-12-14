<?php if (!defined('SENTINEL')) exit;
function advice(string $type):array {
    return match ($type) {
        'PRELOCK'=>['Sắp đạt ngưỡng khóa tự động','Kiểm tra các lần sai liên tiếp. Nếu không nhận ra, hãy rà soát phiên, đổi mật khẩu và bật xác thực hai bước.'],
        'MFA_PAUSE'=>['Tạm dừng bước hai trên mọi trình duyệt','Kiểm tra giờ điện thoại và lịch sử phiên. Khi hết thời gian chờ, đăng nhập lại và dùng mã mới.'],
        'MULTI_SOURCE'=>['Nhiều mạng cùng đăng nhập sai','Kiểm tra xem chủ tài khoản có đổi mạng hoặc dùng VPN. Xem phiên hoạt động trước khi quyết định khóa.'],
        'CONTAIN'=>['Phiên cũ đã bị thu hồi','Chỉ đăng nhập lại từ thiết bị tin cậy sau khi hết khóa. Liên hệ quản trị viên nếu cần hỗ trợ.'],
        'LOCK','MANUAL_LOCK'=>['Đăng nhập mới đang hoặc đã bị hạn chế','Đối chiếu thời điểm, lịch sử và chủ tài khoản trước khi mở khóa. Tạm khóa vẫn giữ phiên đã cấp.'],
        'NEW_CLIENT','NEW_IP','RECOVERED'=>['Có phiên đăng nhập thành công','So sánh giờ và trình duyệt với thiết bị đã dùng. Nếu không nhận ra, thu hồi phiên lạ, đổi mật khẩu và bật 2FA.'],
        'MFA_FAIL','ADMIN_DENIED'=>['Không qua bước xác minh','Kiểm tra thời gian trên ứng dụng và mã đã dùng. Nếu không tự thao tác, hãy kiểm tra phiên và đổi mật khẩu.'],
        'MULTI_ACCOUNT','RATE_LIMIT'=>['Nguồn truy cập cần rà soát','Kiểm tra IP có dùng chung hay không và đối chiếu các lần từ chối. Tránh khóa hàng loạt người dùng hợp lệ.'],
        'SUSPICIOUS'=>['Chủ tài khoản báo hoạt động lạ','Liên hệ xác minh qua kênh tin cậy, xem lại các phiên và thu hồi khi cần. Ghi rõ biện pháp đã thực hiện.'],
        'RECOVERY_USED'=>['Mã dự phòng đã được tiêu thụ','Xác minh người dùng mã. Nếu nghi bị lộ, thu hồi phiên và thiết lập lại 2FA cùng bộ mã dự phòng.'],
        default=>['Cần kiểm tra trạng thái tài khoản','Đối chiếu quyết định quản trị với nhật ký trước khi thay đổi trạng thái.'],
    };
}
function case_trace(PDO $db,array $actor,array $row,array $ids):void {
    [$where,$args]=scope($actor);
    $marks=implode(',',array_fill(0,count($ids),'?'));
    $rows=q($db,"SELECT id,event_type,created_at FROM events WHERE $where AND id IN ($marks) ORDER BY id",array_merge($args,$ids))->fetchAll();
    [$why,$next]=advice($row['event_type']);
    ?>
    <div class="lesson"><b><?=e($why)?></b><p><?=e($next)?></p></div>
    <details class="evidence-trace"><summary>Diễn biến · <?=count($rows)?> sự kiện còn lưu</summary>
    <ol class="trace"><?php foreach($rows as $item):$type=$item['event_type']; ?>
    <li class="trace-<?=e(['high'=>'stop','medium'=>'warn','normal'=>'ok'][risk_level($type)])?>"><time><?=e(date('H:i:s',(int)$item['created_at']))?></time><i></i><div><b><?=e(EVENT_LABELS[$type]??$type)?></b><small><?=e(date('d/m/Y',(int)$item['created_at']))?></small></div><a href="<?=linkto('logs',['event'=>$item['id']])?>">#<?=(int)$item['id']?> ↗</a></li>
    <?php endforeach;?></ol></details>
    <?php
}
