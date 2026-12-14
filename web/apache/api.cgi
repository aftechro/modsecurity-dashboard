#!/usr/bin/perl
require './waf-lib.pl';
&ReadParse();
my $action=$in{'action'} || 'dashboard-status';
my %read=map {$_=>1} qw(ops-status ops-result ops-timeline ops-job ops-history ops-plan-view ops-maintenance-list ops-regression-list ops-access-list ops-export-file ops-export-list ops-audit updates-status updates-job wp-diagnose-presets wp-diagnose-last wp-diagnose-history wp-diagnose-history-item site-logs events-page log-storage site-runtime site-apache domain-report-history domain-report-file security-bulk-history security-status security-job security-change-preview policy-history policy-compare remediation-history wp-protection-status alert-settings alert-reports alert-report configuration read-config event-detail site-status dashboard-status list-rules dashboard-history);
if (!$read{$action}) {
 $ENV{'REQUEST_METHOD'} eq 'POST' || &error('POST required');
 my $expected=csrf();my $got=$in{'csrf'} // '';length($got)==64 || &error('Invalid security token. Reload the dashboard.');
 my $diff=0;for my $i(0..63){$diff|=ord(substr($got,$i,1))^ord(substr($expected,$i,1));}
 $diff==0 || &error('Invalid security token. Reload the dashboard.');
}
my %req;for my $key(qw(action domain mode path rule arg reason id ip text base_hash enabled duration)){$req{$key}=$in{$key} // '';}
$req{'action'}=$action;$req{'client_ip'}=$ENV{'REMOTE_ADDR'} // '';
$req{'admin'}=$base_remote_user;
my ($out,$input);my $pid=open2($out,$input,'/usr/local/lib/modsecurity-operations/gateway.py');print $input JSON::PP->new->encode(\%req);close($input);local $/;my $raw=<$out>;close($out);waitpid($pid,0);my $result=eval{JSON::PP->new->decode($raw)}; $result ||= {ok=>JSON::PP::false,error=>'Invalid management response'};

&webmin_log($action,'modsecurity',$req{'domain'}, {reason=>$req{'reason'},ip=>$req{'ip'},rule=>$req{'rule'}}) if !$read{$action};
print "Content-type: application/json; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n";
print JSON::PP->new->utf8->encode($result);
