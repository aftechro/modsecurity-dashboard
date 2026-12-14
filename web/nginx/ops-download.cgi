#!/usr/bin/perl
require './waf-lib.pl';
use MIME::Base64 qw(decode_base64);
&ReadParse();
my $id=$in{'id'} // ''; $id =~ /^[a-f0-9]{32}$/ || &error('Invalid recovery bundle');
my $result=rpc({action=>'ops-export-file',id=>$id});
print "Content-Type: application/octet-stream\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Disposition: attachment; filename=\"".$result->{'name'}."\"\r\n\r\n";
binmode STDOUT;print decode_base64($result->{'data'});
