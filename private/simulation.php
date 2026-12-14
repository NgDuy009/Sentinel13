<?php
declare(strict_types=1);
if (!defined('SENTINEL')) exit;

// Synthetic events only. No network, credentials, database writes or session changes.
function fixtures(array $cfg): array {
    $limit=$cfg['lock_after'];
    $wait=$cfg['lock_seconds'];
    $many=[];
    for ($i=0;$i<$limit;$i++) $many[]=[$i*3,'A','fail'];
    $t=($limit-1)*3;
    $many[]=[$t+2,'A','ok'];
    $many[]=[$t+$wait,'A','ok'];
    return [
        'lock'=>['Khóa tạm thời','Nhiều lần sai liên tiếp', $many,
            'Trước ngưỡng khóa một lần, hệ thống cảnh báo chủ tài khoản và quản trị viên. Khi đủ số lần sai, hệ thống chặn đăng nhập mới. Thử lại trong lúc khóa không kéo dài thời hạn. Phiên hợp lệ đã mở vẫn được giữ.'],
        'sources'=>['Nhiều nguồn','Một tài khoản, ba IP',[[0,'A','fail'],[12,'B','fail'],[23,'C','fail']],
            'Ba IP có thể là ba kết nối của cùng một người. Đối chiếu chủ tài khoản và phiên hoạt động trước khi can thiệp. Ngưỡng khóa riêng vẫn được áp dụng.'],
        'recovered'=>['Trình duyệt mới','Sai trước, đúng sau',[[0,'A','fail'],[15,'A','fail'],[32,'A','new']],
            'Sau khi xác thực đầy đủ, một trình duyệt chưa từng dùng có thể là thiết bị mới của chủ tài khoản. Nếu không nhận ra, hãy thu hồi phiên, đổi mật khẩu và bật 2FA.'],
        'rate'=>['Giới hạn IP','Một nguồn gửi quá nhiều yêu cầu',
            [[0,'A','batch'],[1,'A','ok'],[$cfg['rate_window'],'A','ok']],
            'Giới hạn theo nguồn có thể ảnh hưởng nhiều người cùng mạng. Việc từ chối ở bước này không tăng số lần sai của tài khoản.'],
        'window'=>['Hết cửa sổ','Các lần sai cách xa nhau',[[0,'A','fail'],[$cfg['failure_window'],'B','fail'],[$cfg['failure_window']+1,'C','fail']],
            'Một lần sai đúng tại biên trái của cửa sổ được loại khỏi phép đếm. Lịch sử gốc vẫn còn đến khi dọn theo chính sách lưu giữ.']
    ];
}

function simulate(array $policy,array $steps): array {
    $windows=[]; $fails=[]; $locked=0; $out=[]; $seen=false;
    foreach ($steps as [$t,$ip,$event]) {
        $w=$windows[$ip]??['start'=>$t,'hits'=>0];
        if ($t-$w['start'] >= $policy['rate_window']) $w=['start'=>$t,'hits'=>0];
        if ($t >= $locked && $locked) { $fails=[]; $seen=false; $locked=0; }
        $fails=array_values(array_filter($fails,fn($f)=>$f[0]>$t-$policy['failure_window']));
        $input=['ok'=>'Đúng thông tin','fail'=>'Sai mật khẩu','new'=>'Đúng · trình duyệt mới','batch'=>'Đủ '.$policy['rate_max'].' yêu cầu hợp lệ'][$event];
        $state='ok'; $effects=[]; $count=count($fails);
        if (!source_allowed($w['hits'],0,$t,$policy)) {
            $state='stop'; $effects[]='Giới hạn IP · HTTP 429';
        } elseif ($locked>$t) {
            $w['hits']++; $state='stop'; $effects[]='Từ chối · còn '.($locked-$t).' giây';
        } elseif ($event==='fail') {
            $w['hits']++; $fails[]=[$t,$ip]; $count=count($fails);
            $state='warn'; $effects[]='Từ chối đăng nhập';
            if (!$seen && distinct_warning(count(array_unique(array_column($fails,1))))) {
                $effects[]='Cảnh báo nhiều IP'; $seen=true;
            }
            if ($count===warning_threshold($policy)) $effects[]='Cảnh báo sắp khóa';
            $locked=lock_deadline($count,$t,$policy);
            if ($locked) { $state='stop'; $effects[]='Khóa '.$policy['lock_seconds'].' giây'; }
        } else {
            $w['hits']+=$event==='batch'?$policy['rate_max']:1;
            $effects[]=$event==='batch'?'Đạt hạn mức IP':'Cho phép truy cập';
            if ($event==='new') { $effects[]='Trình duyệt mới'; $state='warn'; }
            if (unusual_recovery($count,$event==='new')) { $effects[]='Cảnh báo sau lần sai'; $state='warn'; }
            $fails=[]; $count=0; $seen=false;
        }
        $windows[$ip]=$w;
        $out[]=[$t,$ip,$input,$count,implode(' · ',$effects),$state];
    }
    return $out;
}
