#!/usr/local/cpanel/3rdparty/bin/perl
use strict;
use warnings;
require '/usr/local/cpanel/whostmgr/docroot/cgi/modsecurity-dashboard/host-lib.pl';
($ENV{'REQUEST_METHOD'} // '') eq 'POST' || deny();
my $length=$ENV{'CONTENT_LENGTH'} // '0';$length =~ /^\d+$/ && $length>0 && $length<=131072 || deny();
my $raw='';while (length($raw)<$length) { my $n=read(STDIN,my $chunk,$length-length($raw));defined($n) && $n>0 || deny();$raw.=$chunk; }
my $req=eval { JSON::PP->new->decode($raw) };ref($req) eq 'HASH' || deny();
my $expected=token();my $got=delete($req->{'csrf'}) // '';length($got)==64 || deny();
my $diff=0;for my $i(0..63){$diff|=ord(substr($got,$i,1))^ord(substr($expected,$i,1));}$diff==0 || deny();
$req->{'admin'}=$ENV{'REMOTE_USER'};
my ($out,$in);my $pid=IPC::Open2::open2($out,$in,'/usr/bin/python3','/usr/local/lib/modsecurity-dashboard/cpanel_rpc.py');
print $in JSON::PP->new->encode($req);close($in);local $/;my $response=<$out>;close($out);waitpid($pid,0);
my $result=eval { JSON::PP->new->decode($response) } || {ok=>JSON::PP::false,error=>'Invalid native management response'};
headers('application/json');print JSON::PP->new->encode($result);
