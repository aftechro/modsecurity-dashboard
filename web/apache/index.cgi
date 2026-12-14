#!/usr/bin/perl
require './waf-lib.pl';
open(my $f,'<','/usr/share/webmin/modsecurity/dashboard.html') || die 'Dashboard missing';local $/;my $html=<$f>;close($f);my $token=e(csrf());$html=~s/__CSRF__/$token/g;
print "Content-type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'self'; base-uri 'self'; form-action 'self'\r\n\r\n";
print $html;
