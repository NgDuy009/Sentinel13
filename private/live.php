<?php
if(!defined('SENTINEL'))exit;
// Live responses are authenticated, role-scoped, read-only and never extend idle expiry.
function live_view_allowed(string $view,array $u):bool {
 return in_array($view,['logs','alerts','devices'],true)||($u['role']==='admin'&&in_array($view,['admin','users','support','audit'],true))||($u['role']==='user'&&$view==='account');
}
function notification_summary(PDO $db,array $u):array {
 [$w,$a]=alert_where($u);$aud=$u['role'];
 $closed=$aud==='admin'?"'resolved','false_positive','recognized'":"'resolved','false_positive','recognized','suspect'";
 $actionable=$aud==='admin'?'1=1':'events.event_type NOT IN '.notice_types_sql(OWNER_INFO);
 $r=one($db,"SELECT COUNT(*) AS total,COALESCE(SUM(CASE WHEN ar.event_id IS NULL AND er.event_id IS NULL THEN 1 ELSE 0 END),0) AS unread,COALESCE(SUM(CASE WHEN $actionable AND (er.status IS NULL OR er.status NOT IN ($closed)) THEN 1 ELSE 0 END),0) AS pending FROM events LEFT JOIN event_reviews er ON er.event_id=events.id AND er.audience=? LEFT JOIN alert_reads ar ON ar.event_id=events.id AND ar.audience=? WHERE $w",array_merge([$aud,$aud],$a));
 return ['total'=>(int)$r['total'],'unread'=>(int)$r['unread'],'open'=>(int)$r['pending']];
}
function account_filter(string $search,string $state,int $now):array {
 $w='(username LIKE ? OR display_name LIKE ? OR email LIKE ?)';$a=array_fill(0,3,'%'.$search.'%');
 switch($state){case 'disabled':$w.=' AND enabled=0';break;case 'permanent':$w.=' AND enabled<>0 AND permanent_locked<>0';break;case 'temporary':$w.=' AND enabled<>0 AND permanent_locked=0 AND locked_until>?';$a[]=$now;break;case 'active':$w.=' AND enabled<>0 AND permanent_locked=0 AND locked_until<=?';$a[]=$now;break;}
 return [$w,$a];
}
function activity_buckets(PDO $db,array $u,int $start,int $step,int $count,string $format):array {
 // Bucket boundaries are anchored to local midnight, independent of MySQL session timezone.
 if(!in_array($step,[3600,86400],true)||$count<1||$count>31)throw new InvalidArgumentException('Invalid time buckets');
 [$w,$args]=scope($u);$series=[];$max=1;
 for($i=0;$i<$count;$i++)$series[$i]=[date($format,$start+$i*$step),0,0];
 $sql="SELECT FLOOR((created_at-?)/$step) AS bucket,SUM(event_type='SUCCESS') AS ok,SUM(event_type IN ('FAIL','BLOCKED','RATE_BLOCK','MFA_FAIL')) AS bad FROM events WHERE $w AND created_at>=? AND created_at<? AND event_type IN ('SUCCESS','FAIL','BLOCKED','RATE_BLOCK','MFA_FAIL') GROUP BY bucket";
 foreach(q($db,$sql,array_merge([$start],$args,[$start,$start+$step*$count])) as $r){$i=(int)$r['bucket'];if(!isset($series[$i]))continue;$series[$i][1]=(int)$r['ok'];$series[$i][2]=(int)$r['bad'];$max=max($max,$series[$i][1],$series[$i][2]);}
 return [$series,$max];
}
function visible_failure_counts(PDO $db,array $rows,int $now):array {
 global $cfg;if(!$rows)return [];$ids=array_map(fn($r)=>(int)$r['id'],$rows);$marks=implode(',',array_fill(0,count($ids),'?'));$counts=[];
 $sql="SELECT e.user_id,COUNT(*) AS n FROM events e WHERE e.user_id IN ($marks) AND e.event_type='FAIL' AND e.created_at>? AND e.created_at<=? AND e.id>COALESCE((SELECT MAX(b.id) FROM events b WHERE b.user_id=e.user_id AND b.event_type IN ('SUCCESS','LOCK','UNLOCK','CONTAIN','MANUAL_LOCK','PASSWORD','RESET_SELF','RESET_PASSWORD')),0) GROUP BY e.user_id";
 foreach(q($db,$sql,array_merge($ids,[$now-$cfg['failure_window'],$now])) as $r)$counts[(int)$r['user_id']]=(int)$r['n'];return $counts;
}
function live_revision(string $html):string{return hash('sha256',$html);}
function live_render(PDO $db,array $u,string $page,?string &$html,int $unread,int $pending):string {
 global $cfg;$isAdmin=$u['role']==='admin';if(!live_view_allowed($page,$u))throw new RuntimeException('Forbidden view');
 require_once __DIR__.'/ui_helpers.php';ob_start();try{require __DIR__.'/live_pages.php';$html=ob_get_clean();}catch(Throwable $ex){ob_end_clean();throw $ex;}return live_revision($html);
}
function live_json(array $payload,int $code=200):void {
 http_response_code($code);header('Content-Type: application/json; charset=utf-8');header('Cache-Control: no-store, private');echo json_encode($payload,JSON_UNESCAPED_UNICODE|JSON_INVALID_UTF8_SUBSTITUTE|JSON_THROW_ON_ERROR);exit;
}
function live_endpoint(PDO $db,string $method):void {
    global $u,$cfg;
    if ($method!=='GET') {header('Allow: GET');live_json(['error'=>'method'],405);}
    try {
        $db->exec('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
        $db->beginTransaction();
        load_policy($db);
        $u=current_user($db,false);
        if (!$u || empty($_SESSION['csrf'])) {
            $db->rollBack();session_write_close();live_json(['error'=>'expired'],401);
        }
        $view=param('view');$allowed=live_view_allowed($view,$u);
        if ((!$allowed&&in_array($view,['admin','users','support','audit','account'],true)) || ($view==='lab'&&$u['role']!=='admin')) {
            $db->rollBack();session_write_close();live_json(['error'=>'forbidden'],403);
        }
        $auth=hash('sha256',$_SESSION['csrf']);
        if (!hash_equals($auth,$_SERVER['HTTP_X_SENTINEL_SCOPE']??$auth)) {
            $db->rollBack();session_write_close();live_json(['error'=>'changed'],401);
        }
        session_write_close();
        $now=time();
        $tag=pulse_tag($db,$u,$view,$now);
        $out=['auth'=>$auth,'at'=>$now,'view'=>$view,'stamp'=>$tag,'expires'=>session_deadline($db,$u)];
        if (hash_equals($tag,param('stamp'))) {
            $db->commit(); live_json($out+['unchanged'=>true]);
        }
        if($u['role']==='admin')$out['support']=support_count($db);
        $summary=notification_summary($db,$u);
        $out+=['unread'=>$summary['unread'],'open'=>$summary['open'],'signals'=>signal_html($db,$u,$now)];
        if ($allowed) {
            $_GET['page']=$view;$html=null;
            $rev=live_render($db,$u,$view,$html,$summary['unread'],$summary['open']);
            $out['revision']=$rev;
            if (!hash_equals($rev,param('rev'))) $out['html']=$html;
        }
        $db->commit();live_json($out);
    } catch(Throwable $ex) {
        if ($db->inTransaction()) $db->rollBack();
        if (session_status()===PHP_SESSION_ACTIVE) session_write_close();
        error_log('Sentinel live: '.get_class($ex).' code '.$ex->getCode());
        live_json(['error'=>'unavailable'],503);
    }
}
