#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: the browser and autoindex
# options of #759 (group B of #724, plan #736). Each row of the tables below
# is one directive, set in a location of its own, and the request sent to it.
# The browser rows return $ancient_browser and $modern_browser for a given
# User-Agent; the autoindex rows list a directory with one file of a fixed
# size and mtime, under TZ=XYZ-9 (nine hours east of UTC), and compare its
# line in the HTML listing. A location with the defaults shows the change.
# mp4_buffer_size and mp4_max_buffer_size are not here: twinx accepts them.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_content /;
use Socket qw/ CRLF /;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

# a POSIX TZ needs no zone files; nginx reads it at start

$ENV{TZ} = 'XYZ-9';

my $t = Test::Nginx->new()->has(qw/http browser autoindex/);

# browser rows: the directive, what its location sets, the User-Agent sent
# and the body nginx returns, "a=$ancient_browser m=$modern_browser"; the
# location is /b<n>/ for the row's index n; with no browser directive, or a
# browser not listed, nginx counts the browser as ancient

my $msie8 = 'Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 5.1)';
my $msie6 = 'Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)';

my @browser = (
	[ 'defaults', '', 'Lynx/2.8.9', 'a=1 m=' ],
	[ 'defaults', '', $msie8, 'a=1 m=' ],
	[ 'modern_browser', 'modern_browser unlisted;', 'Lynx/2.8.9', 'a= m=1' ],
	[ 'modern_browser', 'modern_browser unlisted;', 'curl/8.0', 'a= m=1' ],
	[ 'ancient_browser', 'modern_browser unlisted; ancient_browser Lynx;',
		'Lynx/2.8.9', 'a=1 m=' ],
	[ 'ancient_browser', 'modern_browser unlisted; ancient_browser Lynx;',
		'curl/8.0', 'a= m=1' ],
	[ 'ancient_browser_value', 'ancient_browser Lynx; '
		. 'ancient_browser_value old;', 'Lynx/2.8.9', 'a=old m=' ],
	[ 'modern_browser', 'modern_browser msie 7.0;', $msie8, 'a= m=1' ],
	[ 'modern_browser', 'modern_browser msie 7.0;', $msie6, 'a=1 m=' ],
	[ 'modern_browser_value', 'modern_browser msie 7.0; '
		. 'modern_browser_value new;', $msie8, 'a= m=new' ],
	[ 'modern_browser_value', 'modern_browser msie 7.0; '
		. 'modern_browser_value new;', $msie6, 'a=1 m=' ],
);

# autoindex rows: the directive, what its location sets besides autoindex on,
# and the line of f.bin (50000 bytes, mtime 2023-11-14 22:13:20 UTC) in the
# listing; the location is /a<n>/ for the row's index n

my @autoindex = (
	[ 'defaults', '', '14-Nov-2023 22:13 +50000' ],
	[ 'autoindex_exact_size', 'autoindex_exact_size off;',
		'14-Nov-2023 22:13 +49K' ],
	[ 'autoindex_exact_size', 'autoindex_exact_size on;',
		'14-Nov-2023 22:13 +50000' ],
	[ 'autoindex_localtime', 'autoindex_localtime on;',
		'15-Nov-2023 07:13 +50000' ],
	[ 'autoindex_localtime', 'autoindex_localtime off;',
		'14-Nov-2023 22:13 +50000' ],
);

my $locations = '';
for my $n (0 .. $#browser) {
	$locations .= "        location /b$n/ { $browser[$n][1] "
		. "return 200 \"a=\$ancient_browser m=\$modern_browser\"; }\n";
}
for my $n (0 .. $#autoindex) {
	$locations .= "        location /a$n/ { alias %%TESTDIR%%/dir/; "
		. "autoindex on; $autoindex[$n][1] }\n";
}

$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

$locations    }
}

END

my $d = $t->testdir();
mkdir("$d/dir");
$t->write_file('dir/f.bin', 'x' x 50000);
utime(1700000000, 1700000000, "$d/dir/f.bin");

$t->plan(@browser * 2 + @autoindex * 2)->run();

###############################################################################

for my $n (0 .. $#browser) {
	my ($name, $conf, $ua, $body) = @{$browser[$n]};
	my $what = "$name, $conf User-Agent $ua";
	my $r = http("GET /b$n/ HTTP/1.0" . CRLF . "Host: localhost" . CRLF
		. "User-Agent: $ua" . CRLF . CRLF);
	like($r, qr/^HTTP\/1\.1 200 /, "$what, status");
	is(http_content($r), $body, "$what, body");
}

for my $n (0 .. $#autoindex) {
	my ($name, $conf, $line) = @{$autoindex[$n]};
	my $what = "$name, $conf";
	my $r = http("GET /a$n/ HTTP/1.0" . CRLF . "Host: localhost" . CRLF
		. CRLF);
	like($r, qr/^HTTP\/1\.1 200 /, "$what, status");
	like($r, qr/>f\.bin<\/a> +$line\x0d?\x0a/, "$what, f.bin line");
}

###############################################################################
