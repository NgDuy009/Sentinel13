<?php
if(PHP_SAPI!=='cli'){http_response_code(403);exit;}
define('SENTINEL',true);require __DIR__.'/../private/core.php';require __DIR__.'/../private/upgrade.php';require __DIR__.'/../private/report_xlsx.php';date_default_timezone_set('Asia/Ho_Chi_Minh');
$n=0;$failed=0;function test9($name,$ok){global $n,$failed;$n++;if(!$ok)$failed++;echo ($ok?'PASS':'FAIL').' | '.$name.PHP_EOL;}
$ts=1764558000;$events=[];foreach(['SUCCESS','FAIL','LOCK','RATE_BLOCK','MFA_FAIL','NEW_CLIENT'] as $i=>$t)$events[]=['id'=>$i+1,'user_id'=>1,'username'=>'=1+1','event_type'=>$t,'ip'=>'::1','client'=>'Chrome/148 Windows','detail'=>'Dữ liệu <&> _x0041_','created_at'=>$ts+$i];
function zip_entries($bytes){$entries=[];$p=0;while(substr($bytes,$p,4)==="PK\x03\x04"){$h=unpack('Vsig/vversion/vflags/vmethod/vtime/vdate/Vcrc/Vcompressed/Vsize/vname/vextra',substr($bytes,$p,30));$name=substr($bytes,$p+30,$h['name']);$start=$p+30+$h['name']+$h['extra'];$data=substr($bytes,$start,$h['size']);if(crc32($data)!==$h['crc'])throw new RuntimeException('CRC mismatch');$entries[$name]=$data;$p=$start+$h['compressed'];}return $entries;}
$bytes=report_event_rows($events,6,'Bộ lọc: Tất cả','admin',$ts);$z=zip_entries($bytes);$summary=$z['xl/worksheets/sheet1.xml'];$detail=$z['xl/worksheets/sheet2.xml'];$daily=$z['xl/worksheets/sheet3.xml'];
test9('xlsx archive contains all 8 required parts',count($z)===8);
test9('three named sheets',str_contains($z['xl/workbook.xml'],'Nhật ký chi tiết')&&str_contains($z['xl/workbook.xml'],'Thống kê theo ngày'));
test9('count total matches sample',str_contains($summary,'r="B6" s="8"><v>6</v>'));
test9('authentication failures count',str_contains($summary,'r="B8" s="8"><v>2</v>'));
test9('severity counts normal 1 medium 2 high 3',str_contains($summary,'r="B14" s="8"><v>1</v>')&&str_contains($summary,'r="B15" s="8"><v>2</v>')&&str_contains($summary,'r="B16" s="8"><v>3</v>'));
test9('all rows in detail and filter',str_contains($detail,'<autoFilter ref="A4:H10"/>')&&str_contains($detail,'r="H10"'));
test9('formula-like strings are explicit text not formulas',str_contains($detail,'t="inlineStr"><is><t xml:space="preserve">=1+1</t>')&&!str_contains($detail,'<f>'));
test9('XML escaped and OOXML literal sequence escaped',str_contains($detail,'&lt;&amp;&gt; _x005F_x0041_'));
test9('daily counts match',str_contains($daily,'r="B4" s="8"><v>6</v>'));
test9('empty export valid with no fake data',str_contains(zip_entries(report_event_rows([],0,'Không có','admin',$ts))['xl/worksheets/sheet1.xml'],'r="B6" s="8"><v>0</v>'));
test9('truncation disclosed',str_contains(zip_entries(report_event_rows($events,10,'Tất cả','admin',$ts))['xl/worksheets/sheet1.xml'],'Giới hạn 6 bản ghi mới nhất trên 10'));
if(isset($argv[1]))file_put_contents($argv[1],$bytes);echo ($n-$failed).'/'.$n.' passed'.PHP_EOL;exit($failed?1:0);
