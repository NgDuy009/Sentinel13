<?php
// CLI only. Local test mailbox, not a public web endpoint. Never use on shared servers.
if(PHP_SAPI!=='cli'){http_response_code(403);exit;}
define('SENTINEL',true);$cfg=require __DIR__.'/../private/config.php';
if(!$cfg['local_only']||$cfg['mail_mode']!=='local_outbox'){fwrite(STDERR,"Local mailbox disabled.\n");exit(1);}
$dir=$cfg['mail_outbox']??__DIR__.'/../private/mail_outbox';$files=glob($dir.'/*.json')?:[];usort($files,fn($a,$b)=>filemtime($b)<=>filemtime($a));if (($argv[1]??'')==='--ask') {echo 'Email thử nghiệm (Enter để xem 5 thư gần nhất) ';$filter=strtolower(trim(fgets(STDIN)));}else $filter=strtolower($argv[1]??'');$count=0;foreach($files as $file){$m=json_decode(file_get_contents($file),true);if(!$m||($filter!==''&&strtolower($m['to'])!==$filter))continue;if(time()-(int)$m['created_at']>1800)continue;echo "\nTO: ".$m['to']."\nSUBJECT: ".$m['subject']."\n".$m['body']."\n";if(++$count>=5)break;}if(!$count)echo "No recent local messages.\n";
