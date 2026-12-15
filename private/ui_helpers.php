<?php
if(!defined('SENTINEL'))exit;
function linkto($p,$extra=[]){return e(href($p,$extra));}
function brand(){return '<a class="brand" href="index.php"><svg width="36" height="40" viewBox="0 0 36 40" fill="none" aria-hidden="true"><path d="M18 2 33 8v11q0 11-15 19Q3 30 3 19V8z" stroke="currentColor" stroke-width="2.8"/><path d="M25 12H15l-4 5 13 5-4 5h-9" stroke="currentColor" stroke-linejoin="round" stroke-width="3"/></svg><span>Sentinel</span></a>';}
function ui_icon($name){
 $paths=[
 'support'=>'<path d="M3 14v-2a9 9 0 1 1 18 0v4q0 5-6 5h-3M3 12h4v6H5a2 2 0 0 1-2-2zm18 0h-4v6h2a2 2 0 0 0 2-2z"/>',
 'mail'=>'<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/>',
 'monitor'=>'<rect x="2" y="4" width="20" height="13" rx="2"/><path d="M8 21h8m-4-4v4"/>',
 'lab'=>'<path d="M8 3h8M10 3v7L3 20q0 1 2 1h14q2 0 2-1l-7-10V3M7 15h10"/>',
 'audit'=>'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l4 2"/>',
 'security'=>'<path d="M12 2 21 6v6c0 5-4 8-9 10-5-2-9-5-9-10V6z"/><path d="m8 12 3 3 5-6"/>',
 'admin'=>'<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
 'account'=>'<path d="M12 3 3 10v11h18V10z"/><path d="M9 21v-7h6v7"/>',
 'users'=>'<circle cx="9" cy="8" r="3"/><path d="M3 20v-2a6 6 0 0 1 12 0v2M16 5a3 3 0 0 1 0 6m2 3a5 5 0 0 1 3 4v2"/>',
 'logs'=>'<rect x="5" y="3" width="14" height="18" rx="2"/><path d="M9 8h6m-6 4h6m-6 4h4"/>',
 'alerts'=>'<path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9M10 21h4"/>',
 'policy'=>'<path d="M12 2 21 6v6c0 5-4 8-9 10-5-2-9-5-9-10V6z"/><path d="m8 12 3 3 5-6"/>',
 'profile'=>'<circle cx="12" cy="8" r="4"/><path d="M4 21v-2a8 8 0 0 1 16 0v2"/>',
 'lock'=>'<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3m-4 5v2"/>',
 'activity'=>'<path d="M2 12h5l3-8 4 16 3-8h5"/>',
 'check'=>'<path d="m5 12 4 4L19 6"/>',
 'warning'=>'<path d="M12 3 2 21h20zM12 9v5m0 3v.1"/>',
 'menu'=>'<path d="M4 6h16M4 12h16M4 18h16"/>',
 'motion'=>'<path d="M3 8h7m-7 8h7m4-12 7 8-7 8z"/>',
 'settings'=>'<path d="M12 3.5l1.5.6 1.2-1 1.8 1.8-1 1.2.6 1.5 1.6.3v2.6l-1.6.3-.6 1.5 1 1.2-1.8 1.8-1.2-1-1.5.6-.3 1.6H10l-.3-1.6-1.5-.6-1.2 1-1.8-1.8 1-1.2-.6-1.5-1.6-.3V8.9l1.6-.3.6-1.5-1-1.2 1.8-1.8 1.2 1 1.5-.6.3-1.6h2.6z"/><circle cx="12" cy="12" r="3.2"/>' ];
 return '<svg class="ui-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'.($paths[$name]??$paths['policy']).'</svg>';
}
function show_events(array $rows){
 global $u;$admin=$u['role']==='admin';?>
 <div class="table-wrap history"><table><thead><tr><th>Thời gian</th><?php if($admin):?><th>Tài khoản</th><?php endif;?><th>Sự kiện</th><th>Thiết bị và IP</th><th>Chi tiết</th></tr></thead><tbody>
 <?php foreach($rows as $r):
 $type=$r['event_type'];$level=risk_level($type);
 $cls=$level==='high'?'danger':($level==='medium'?'warn':(in_array($type,['SUCCESS','ENABLE','UNLOCK','REGISTER'])?'success':'info'));
 $isAlert=(in_array($type,ALERT_TYPES)&&($admin||$type!=='SUSPICIOUS'))||(!$admin&&in_array($type,OWNER_INFO,true));
 ?>
 <tr class="<?=(int)param('event')===(int)$r['id']?'focused-event':''?>">
 <td><a href="<?=linkto('logs',['event'=>$r['id']])?>"><?=e(date('H:i:s',(int)$r['created_at']))?></a><small class="block muted"><?=e(date('d/m/Y',(int)$r['created_at']))?></small></td>
 <?php if($admin):?><td><?php if($r['user_id']):?><a href="<?=linkto('users',['id'=>$r['user_id']])?>"><?=e($r['username'])?></a><?php else:?><?=e($r['username'])?><?php endif;?></td><?php endif;?>
 <td><?php if($isAlert):?><a href="<?=linkto('alerts',['id'=>$r['id']])?>"><?php endif;?><span class="pill <?=$cls?>"><?=e(EVENT_LABELS[$type]??$type)?></span><?php if($isAlert):?></a><?php endif;?></td>
 <td><?php if($r['client']==='Sentinel'&&$r['ip']===''):?>Hệ thống<?php else:?><?=e(browser_label($r['client']))?><small class="block muted"><?=e(mask_ip($r['ip'],$admin))?></small><?php endif;?></td>
 <td><?=e(event_text($r,$admin))?></td></tr>
 <?php endforeach;if(!$rows):?><tr><td colspan="<?=$admin?5:4?>" class="empty">Chưa có sự kiện phù hợp.</td></tr><?php endif;?></tbody></table></div>
<?php }
function alerts($error,$notice){if($error):?><div class="notice danger" role="alert"><?=e($error)?></div><?php endif;if($notice):?><div class="notice <?=e($notice[1])?>" role="status"><?=e($notice[0])?></div><?php endif;}
