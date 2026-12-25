#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use Socket qw/ SOL_SOCKET SO_RCVBUF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my ($size, $cut) = (8000000, 7000500);
my %ports = (proxy => 8081, fastcgi => 8082, scgi => 8083, uwsgi => 8084,
	h2 => 8085);
my @uris = map { ("$_/read", "$_/sendfile") } sort keys %ports;

my $t = Test::Nginx->new()
	->has(qw/http proxy fastcgi scgi uwsgi http_v2/)->plan(3 * @uris);

my $locations = '';

for my $uri (@uris) {
	my ($module) = split m!/!, $uri;
	my $sendfile = $uri =~ /sendfile/ ? 'on' : 'off';
	my $pass = $module eq 'proxy' ? 'proxy_pass http://'
		: $module eq 'h2' ? 'proxy_http_version 2; proxy_pass http://'
		: "${module}_pass ";
	$locations .= "location /$uri { sendfile $sendfile; "
		. "${pass}127.0.0.1:$ports{$module}; }\n";
}

$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    client_max_body_size 32m;
    client_body_buffer_size 1k;
    client_body_in_file_only clean;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        $locations
    }
}

END

my $d = $t->testdir();

$t->run_daemon(\&daemon, port($ports{$_}), $_, $d) for sort keys %ports;
$t->todo_alerts();
$t->run();
$t->waitforsocket('127.0.0.1:' . port($_)) for values %ports;

for my $uri (@uris) {
	unlink "$d/seen";

	like(http("POST /$uri HTTP/1.0\x0d\x0aHost: localhost\x0d\x0a"
		. "Content-Length: $size\x0d\x0a\x0d\x0a" . 'Z' x $size),
		qr/^HTTP\S+ 502 /, "$uri status");

	my $sent = $uri =~ /sendfile/ ? $cut : $cut - $cut % 1024;
	$t->waitforfile("$d/seen");
	is($t->read_file('seen'), $sent, "$uri body sent");

	my ($line) = grep { m!POST /$uri ! && !/\[(?:warn|notice)\]/ }
		split /\n/, $t->read_file('error.log');
	my $reason = $uri =~ /sendfile/
		? qr/sendfile\(\) reported that "\S+" was truncated at $cut/
		: qr/pread\(\) read only @{[$cut % 1024]} of 1024 from "\S+"/;
	like($line // '', qr/\[alert\] \S+ \*\d+ $reason while sending request to upstream, client: /,
		"$uri reason");
}

sub daemon {
	my ($port, $module, $d) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	setsockopt($server, SOL_SOCKET, SO_RCVBUF, 4096);

	local $SIG{PIPE} = 'IGNORE';

	while (my $s = $server->accept()) {
		my $body = 0;
		$s->sysread(my $got, 4096) or next;
		$got =~ s/^.*?(?=Z{3}|$)//s;

		select undef, undef, undef, 0.3;
		if ($module eq 'h2') {
			$s->syswrite(pack('CnCCNnN', 0, 6, 4, 0, 0, 4, 0x7fffffff)
				. pack('CnCCNN', 0, 4, 8, 0, 0, 0x7fff0000));
		}

		my ($file) = grep { -f && -s _ == $size } glob "$d/*/*";
		truncate $file, $cut or die "truncate: $!\n";

		do {
			$body += $got =~ tr/Z//;
		} while ($s->sysread($got, 65536));

		open my $f, '>', "$d/seen.new" or die "open: $!\n";
		print $f $body;
		close $f;
		rename "$d/seen.new", "$d/seen";

		$s->close();
	}
}
