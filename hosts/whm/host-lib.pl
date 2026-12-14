use strict;
use warnings;
use lib '/usr/local/cpanel';
use Whostmgr::ACLS ();
use JSON::PP;
use Digest::SHA qw(hmac_sha256_hex);
use IPC::Open2;
Whostmgr::ACLS::init_acls();
sub deny { print "Status: 403 Forbidden\r\nContent-Type: application/json\r\nCache-Control: no-store\r\n\r\n{\"ok\":false,\"error\":\"Root WHM session required\"}"; exit; }
Whostmgr::ACLS::checkacl('all') && ($ENV{'REMOTE_USER'} // '') eq 'root' || deny();
sub token {
 open(my $f,'<','/etc/modsecurity-dashboard/csrf.key') || deny();local $/;my $key=<$f>;close($f);
 return hmac_sha256_hex(($ENV{'REMOTE_USER'} // '')."\0".($ENV{'HTTP_COOKIE'} // '')."\0".($ENV{'SCRIPT_NAME'} // '' =~ m{(/cpsess[0-9]+)} ? $1 : ''),$key);
}
sub headers {
 my ($type)=@_;
 print "Content-Type: $type; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'self'; base-uri 'self'; form-action 'self'\r\n\r\n";
}
1;
