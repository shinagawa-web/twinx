#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl limit_req stream stream_ssl stream_return stream_upstream_zone mail mail_ssl imap/);

my $ssl = 'ssl_session_cache shared:X:1m;';
my $larger = 'ssl_session_cache shared:X:2m;';
my $up = "upstream u {\nserver 127.0.0.1:8081;\nzone X 1m;\n}";
my $req = 'limit_req_zone $uri zone=X:1m rate=1r/s;';
my $http_server = "server {\nlisten 127.0.0.1:8080;\n$ssl\n}";
my $stream_server = "server {\nlisten 127.0.0.1:8082;\n$ssl\nreturn 1;\n}";
my $mail_server = "server {\nlisten 127.0.0.1:8143;\nprotocol imap;\n$ssl\n}";

my @refused = (
	'http, stream' => [http => $ssl, stream => $ssl], 1,
	'stream, http' => [stream => $ssl, http => $ssl], 1,
	'http, mail' => [http => $ssl, mail => $ssl], 1,
	'mail, http' => [mail => $ssl, http => $ssl], 1,
	'stream, mail' => [stream => $ssl, mail => $ssl], 1,
	'mail, stream' => [mail => $ssl, stream => $ssl], 1,
	'another size' => [http => $ssl, mail => $larger], 1,
	'servers of http and stream' => [http => $http_server, stream => $stream_server], 3,
	'servers of stream and mail' => [stream => $stream_server, mail => $mail_server], 4,
	'servers of mail and http' => [mail => $mail_server, http => $http_server], 3,
	'upstreams of http and stream' => [http => $up, stream => $up], 3,
	'limit_req_zone, session cache of mail' => [http => $req, mail => $ssl], 1,
);

$t->plan(@refused / 3 + 2);
$t->write_file('error.log', '');

while (my ($name, $blocks, $line) = splice @refused, 0, 3) {
	my $at = 4 + ($blocks->[1] =~ tr/\n//) + 1 + $line;
	like(checked($t, @$blocks), qr/\[emerg\] (?:\d+#\d+: )?the shared memory zone "X" is already declared for a different use in \S+test\.conf:$at$/m, $name);
}

like(checked($t, http => "$ssl\n$http_server"), qr/test is successful/, 'twice in http');
like(checked($t, mail => "$ssl\n$mail_server"), qr/test is successful/, 'twice in mail');

sub checked {
	my ($t, @blocks) = @_;
	my $d = $t->testdir();
	my %globals = (http => $t->test_globals_http(), stream => $t->test_globals_stream(), mail => 'auth_http 127.0.0.1:8080;');
	my $text = "events { }\n";
	while (my ($block, $body) = splice @blocks, 0, 2) {
		(my $globals = $globals{$block}) =~ s/\n/ /g;
		$text .= "$block { $globals\n$body\n}\n";
	}

	open my $f, '>', "$d/test.conf" or die "Can't write test.conf: $!\n";
	print $f $text;
	close $f;

	return `$Test::Nginx::NGINX -t -p $d/ -c test.conf -e test.log -g 'pid $d/test.pid;' 2>&1`;
}
