use JSON::PP;
use Digest::SHA qw(hmac_sha256_hex);
use IPC::Open2;
BEGIN { push(@INC, '/usr/share/webmin'); }
use WebminCore;
&init_config();
sub ops_is_administrator { open(my $f,'<','/etc/modsecurity-operations/config.json') || return 0; local $/; my $c=eval { JSON::PP->new->decode(<$f>) }; close($f); return $c && grep { $_ eq $base_remote_user } @{$c->{'administrators'} || ['root']}; }
sub ops_has_delegated_role {
 open(my $roles,'<','/etc/modsecurity-operations/access.json') || return 0;
 local $/;my $data=eval { JSON::PP->new->decode(<$roles>) };close($roles);
 return $data && exists($data->{'users'}->{$base_remote_user});
}
(ops_is_administrator() || ops_has_delegated_role()) || &error('No dashboard access is assigned to this Webmin account.');
if (!ops_is_administrator()) {
 my $script=$ENV{'SCRIPT_NAME'} // '';
 $script =~ m{/(?:index|api|guide|ops-download)\.cgi$} || &error('This delegated role uses the scoped dashboard interface.');
}

sub e { return &html_escape(defined($_[0]) ? $_[0] : ''); }
sub csrf {
 open(my $k,'<','/etc/aftech-waf/csrf.key') || &error('Cannot read security token key');
 local $/; my $secret=<$k>; close($k);
 return hmac_sha256_hex($base_remote_user."\0".($ENV{'HTTP_COOKIE'} // ''),$secret);
}
sub rpc {
 my ($req)=@_;$req->{'admin'}=$base_remote_user;
 my ($out,$in);my $pid=open2($out,$in,'/usr/local/lib/modsecurity-operations/gateway.py');
 print $in JSON::PP->new->encode($req);close($in);
 local $/;my $raw=<$out>;close($out);waitpid($pid,0);
 my $data=eval {JSON::PP->new->decode($raw)};
 $data || &error('The firewall manager returned an invalid response. See the server log.');
 $data->{'ok'} || &error(e($data->{'error'}));return $data;
}
sub form_begin {
 my ($action)=@_;
 print &ui_form_start('save.cgi','post');
 print &ui_hidden('csrf',csrf()),&ui_hidden('action',$action);
}
sub form_end {my($text)=@_;print &ui_form_end([[undef,$text]]);}
1;
