#!/usr/bin/perl
require './waf-lib.pl';
use MIME::Base64 qw(decode_base64);
&ReadParse();
my $format=($in{'format'} // '') eq 'html' ? 'html' : 'pdf';
my $r=rpc({action=>'domain-report-file',domain=>$in{'domain'} // '',id=>$in{'id'} // '',mode=>$format});
print "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n";
if ($format eq 'html') {
 print "Content-Type: text/html; charset=utf-8\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; sandbox; frame-ancestors 'self'\r\n";
} else {
 my $disposition=($in{'inline'} // '') eq '1' ? 'inline' : 'attachment';
 print "Content-Type: application/pdf\r\nContent-Disposition: $disposition; filename=\"".$r->{'filename'}."\"\r\n";
}
print "\r\n";
print decode_base64($r->{'data'});
