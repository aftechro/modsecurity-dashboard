#!/usr/local/cpanel/3rdparty/bin/perl
use strict;
use warnings;
require '/usr/local/cpanel/whostmgr/docroot/cgi/modsecurity-dashboard/host-lib.pl';
# Token is scoped to the session, not to the index/api script name.
open(my $f,'<','/usr/local/cpanel/whostmgr/docroot/cgi/modsecurity-dashboard/dashboard.html') || die 'Dashboard missing';
local $/;my $html=<$f>;close($f);my $token=token();$html =~ s/__CSRF__/$token/g;
headers('text/html');print $html;
