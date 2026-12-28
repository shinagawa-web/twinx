#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl socket_ssl/)
	->has_daemon('openssl');

plan(skip_all => 'no Linux KTLS') unless -r '/proc/net/tls_stat';

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;
    sendfile on;
    log_format bytes $uri:$status:$body_bytes_sent;

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  localhost;
        ssl_conf_command Options KTLS;
        access_log %%TESTDIR%%/ktls.log bytes;
        error_log %%TESTDIR%%/cut.log info;

        location /chunked/ {
            alias %%TESTDIR%%/;
            sendfile_max_chunk 8k;
            limit_rate 2m;
        }
    }

    server {
        listen       127.0.0.1:8444 ssl;
        server_name  localhost;
        access_log %%TESTDIR%%/plain.log bytes;
        error_log %%TESTDIR%%/cut.log info;
    }
}

EOF

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

my $d = $t->testdir();

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate for localhost: $!\n";

my $mid = join('', map { sprintf('%07d', $_) } 1 .. 40000);
$t->write_file('mid.html', $mid);
$t->write_file('cut.html', 'x' x (48 << 20));
$t->write_file('cut2.html', 'x' x (48 << 20));

$t->try_run('no ssl_conf_command')->plan(9);

my $before = tls_stat();
is(get(8443, '/mid.html'), $mid, 'ktls sendfile body');
is(get(8443, '/chunked/mid.html'), $mid, 'ktls sendfile_max_chunk limit_rate body');
cmp_ok(delta($before, tls_stat(), 'TlsTxSw'), '>', 0, 'TlsTxSw rose');

is(logged('ktls.log', 2), "/mid.html:200:280000\n/chunked/mid.html:200:280000\n",
	'ktls body_bytes_sent');

cmp_ok(length(truncated(8443, 'cut.html')), '<', 48 << 20, 'ktls truncated body short');
my ($head, $body) = split /\r\n\r\n/, truncated(8444, 'cut2.html'), 2;
like($head // '', qr/^HTTP\/1\.1 200 /, 'plain truncated status');
ok(($body // '') =~ /^x+\z/ && length($body) < 48 << 20, 'plain truncated body short');

my $errors = wait_log(qr/cut2\.html/);
like($errors, qr/\[alert\].*SSL_sendfile\(\) reported that "[^"]*cut\.html" was truncated at \d+/,
	'ktls truncation reported by SSL_sendfile');
is(join(' ', $errors =~ /(\w+\(\)) [^\n]*cut2\.html/g), 'pread()',
	'no SSL_sendfile without ktls');

sub tls_stat {
	my %stat;
	open my $fh, '<', '/proc/net/tls_stat' or return \%stat;
	while (<$fh>) {
		$stat{$1} = $2 if /^(\w+)\s+(\d+)/;
	}
	close $fh;
	return \%stat;
}

sub delta {
	my ($before, $after, $key) = @_;
	return ($after->{$key} // 0) - ($before->{$key} // 0);
}

sub logged {
	my ($name, $lines) = @_;
	my $log = '';
	for (1 .. 50) {
		$log = -e "$d/$name" ? slurp_file("$d/$name") : '';
		last if ($log =~ tr/\n//) >= $lines;
		select undef, undef, undef, 0.1;
	}
	return $log;
}

sub wait_log {
	my ($re) = @_;
	my $log = '';
	for (1 .. 50) {
		$log = -e "$d/cut.log" ? slurp_file("$d/cut.log") : '';
		last if $log =~ $re;
		select undef, undef, undef, 0.1;
	}
	return $log;
}

sub slurp_file {
	my ($path) = @_;
	open my $fh, '<', $path or return '';
	local $/;
	my $text = <$fh>;
	close $fh;
	return $text // '';
}

sub connect_to {
	my ($port) = @_;
	return IO::Socket::SSL->new(
		PeerAddr => '127.0.0.1:' . port($port),
		SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE(),
	);
}

sub get {
	my ($port, $uri) = @_;
	my $s = connect_to($port) or return "connect failed";
	print $s "GET $uri HTTP/1.0\r\nHost: localhost\r\n\r\n";
	my $buf = slurp($s);
	close $s;
	my (undef, $body) = split /\r\n\r\n/, $buf, 2;
	return $body;
}

sub truncated {
	my ($port, $name) = @_;
	my $s = connect_to($port) or return '';
	print $s "GET /$name HTTP/1.0\r\nHost: localhost\r\n\r\n";
	select undef, undef, undef, 1;
	truncate("$d/$name", 0) or die "Can't truncate $name: $!\n";
	my $buf = slurp($s);
	close $s;
	return $buf;
}

sub slurp {
	my ($s) = @_;
	my $buf = '';
	local $SIG{ALRM} = sub { die "timeout\n" };
	eval {
		alarm(20);
		while (1) {
			my $n = $s->sysread($buf, 65536, length $buf);
			last unless $n;
		}
	};
	alarm(0);
	return $buf;
}
