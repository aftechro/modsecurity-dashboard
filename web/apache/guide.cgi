#!/usr/bin/perl
require './waf-lib.pl';
if (!ops_is_administrator()) { print "Content-type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\n\r\n"; print "Use Operations for findings within your assigned role and websites. An administrator reviews and applies changes."; exit; }
open(my $guide,'<','/etc/apache-waf/README.txt') || die 'Guide unavailable';local $/;my $text=<$guide>;close($guide);
print "Content-type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n";
print $text;
