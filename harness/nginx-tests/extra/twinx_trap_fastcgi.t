#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: two FastCGI traps.
# SCRIPT_FILENAME: the stock fastcgi_params file has no SCRIPT_FILENAME (only
# fastcgi.conf has it), and a level's own fastcgi_param replaces those it would
# inherit, so PHP-FPM can get no script to run. Any file as PHP: a regex
# location for .php that passes the request on without checking that the
# script exists sends /uploads/x.jpg/a.php, and with cgi.fix_pathinfo PHP runs
# uploads/x.jpg. On nginx each case sends a request to a small FastCGI server
# that answers with the file PHP-FPM would run. On twinx each case runs
# "twinx check" and checks that it warns exactly when the trap happens.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;

# twinx has no FastCGI module: it only checks the configurations
my $t = Test::Nginx->new()->has(qw/http rewrite/, $twinx ? () : 'fastcgi')
	->plan(17);

my $d = $t->testdir();

# nginx's stock files
my @params = map { "fastcgi_param  $_;\n" } (
	'QUERY_STRING $query_string', 'REQUEST_METHOD $request_method',
	'CONTENT_TYPE $content_type', 'CONTENT_LENGTH $content_length',
	'SCRIPT_NAME $fastcgi_script_name', 'REQUEST_URI $request_uri',
	'DOCUMENT_URI $document_uri', 'DOCUMENT_ROOT $document_root',
	'SERVER_PROTOCOL $server_protocol', 'REQUEST_SCHEME $scheme',
	'HTTPS $https if_not_empty', 'GATEWAY_INTERFACE CGI/1.1',
	'REMOTE_ADDR $remote_addr', 'REMOTE_PORT $remote_port',
	'SERVER_ADDR $server_addr', 'SERVER_PORT $server_port',
	'SERVER_NAME $server_name', 'REDIRECT_STATUS 200');
$t->write_file('fastcgi_params', join '', @params);
$t->write_file('fastcgi.conf', join '',
	"fastcgi_param  SCRIPT_FILENAME \$document_root\$fastcgi_script_name;\n",
	@params);

mkdir "$d/html";
mkdir "$d/html/uploads";
$t->write_file('html/index.php', '<?php echo "index";');
$t->write_file('html/uploads/x.jpg', 'not an image');

unless ($twinx) {
	$t->run_daemon(\&fastcgi_daemon, port(8081), $d);
	$t->waitforsocket('127.0.0.1:' . port(8081));
}

###############################################################################

# each: a name, the trap it falls into or 0, the server's directives, a
# request, and what nginx answers: the file PHP-FPM runs, "no script", or 404

my $p = 'fastcgi_pass 127.0.0.1:8081;';

my @cases = (
	'fastcgi_params in a .php location', 'script',
	"location ~ \\.php\$ { try_files \$uri =404; include fastcgi_params; $p }",
	'/index.php', 'no script',
	'fastcgi_params in the server', 'script',
	"include fastcgi_params; location ~ \\.php\$ { try_files \$uri =404; $p }",
	'/index.php', 'no script',
	'own fastcgi_param replaces fastcgi.conf', 'script',
	"include fastcgi.conf; location / { fastcgi_param PATH_INFO \$uri; $p }",
	'/index.php', 'no script',
	'no fastcgi_param', 'script',
	"location / { $p }", '/index.php', 'no script',
	'QUERY_STRING only', 'script',
	"location / { fastcgi_param QUERY_STRING \$query_string; $p }",
	'/index.php', 'no script',

	'\.php$ without try_files', 'php',
	"location ~ \\.php\$ { include fastcgi.conf; $p }",
	'/uploads/x.jpg/a.php', 'runs html/uploads/x.jpg',
	'\.php without try_files', 'php',
	"location ~ \\.php { include fastcgi.conf; $p }",
	'/uploads/x.jpg/a.php', 'runs html/uploads/x.jpg',
	'~* \.php$ without try_files', 'php',
	"location ~* \\.php\$ { include fastcgi.conf; $p }",
	'/uploads/x.jpg/a.php', 'runs html/uploads/x.jpg',
	'split_path_info without try_files', 'php',
	"location ~ [^/]\\.php(/|\$) { fastcgi_split_path_info ^(.+?\\.php)(/.*)\$; "
	. "include fastcgi.conf; $p }",
	'/uploads/x.jpg/a.php', 'runs html/uploads/x.jpg',
	'split_path_info .+ without try_files', 'php',
	"location ~ \\.php\$ { fastcgi_split_path_info ^(.+\\.php)(/.+)\$; "
	. "include fastcgi.conf; $p }",
	'/uploads/x.jpg/a.php', 'runs html/uploads/x.jpg',

	'fastcgi.conf', 0,
	"location ~ \\.php\$ { try_files \$uri =404; include fastcgi.conf; $p }",
	'/index.php', 'runs html/index.php',
	'fastcgi_params with SCRIPT_FILENAME', 0,
	"location ~ \\.php\$ { try_files \$uri =404; include fastcgi_params; "
	. "fastcgi_param SCRIPT_FILENAME \$document_root\$fastcgi_script_name; $p }",
	'/index.php', 'runs html/index.php',
	'fastcgi.conf in the server', 0,
	"include fastcgi.conf; location ~ \\.php\$ { try_files \$uri =404; $p }",
	'/index.php', 'runs html/index.php',
	'try_files $uri =404', 0,
	"location ~ \\.php\$ { try_files \$uri =404; include fastcgi.conf; $p }",
	'/uploads/x.jpg/a.php', '404',
	'try_files $fastcgi_script_name =404', 0,
	"location ~ [^/]\\.php(/|\$) { fastcgi_split_path_info ^(.+?\\.php)(/.*)\$; "
	. "try_files \$fastcgi_script_name =404; include fastcgi.conf; $p }",
	'/uploads/x.jpg/a.php', '404',
	'if !-f', 0,
	"location ~ \\.php\$ { if (!-f \$request_filename) { return 404; } "
	. "include fastcgi.conf; $p }",
	'/uploads/x.jpg/a.php', '404',
	'exact location', 0,
	"location = /index.php { include fastcgi.conf; $p }",
	'/uploads/x.jpg/a.php', '404',
);

my ($right, $total) = (0, 0);
my ($warned, $trapped, $quiet, $clean) = (0, 0, 0, 0);

while (my ($name, $trap, $directives, $uri, $nginx) = splice @cases, 0, 5) {
	my $conf = "    server { listen 127.0.0.1:8080; root html; $directives }\n";
	my $what = ($trap ? "trap $trap, " : 'no trap, ') . $name;
	$total++;
	if ($twinx) {
		my $warns = check($t, $conf, $trap) ? 1 : 0;
		$trap ? $trapped++ : $clean++;
		$warned++ if $trap && $warns;
		$quiet++ if !$trap && !$warns;
		is($warns ? 'warns' : 'quiet', $trap ? 'warns' : 'quiet', $what);
		next;
	}
	start($t, $conf);
	$right++ if is(answer($uri), $nginx, $what);
}

if ($twinx) {
	note("warns on $warned of $trapped in the trap, "
		. "quiet on $quiet of $clean not in it");
} else {
	note("$right of $total as expected");
}

# twinx does not serve FastCGI: it starts once on a plain configuration, so
# that Test::Nginx's own checks at exit find its error.log

$t->write_file_expand('nginx.conf', conf("    server { listen 127.0.0.1:8080; }\n"))
	if $twinx;
eval { $t->run(); } if $twinx;

###############################################################################

sub conf {
	my ($conf) = @_;
	return <<'END' . $conf . "}\n";

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

END
}

sub start {
	my ($t, $conf) = @_;

	$t->stop();
	$t->write_file_expand('nginx.conf', conf($conf));
	eval { $t->run(); };
}

# whether "twinx check" warns about the trap, or with no trap, about either

sub check {
	my ($t, $conf, $trap) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('nginx.conf', conf($conf));
	my $out = `cd $d && $Test::Nginx::NGINX check $d/nginx.conf 2>&1`;
	my $script = $out =~ /^warning: no "fastcgi_param SCRIPT_FILENAME" applies/m;
	my $php = $out =~ /^warning: .* without checking that the script exists/m;
	return $script if $trap eq 'script';
	return $php if $trap eq 'php';
	return $script || $php;
}

sub answer {
	my ($uri) = @_;
	my $r = http_get($uri);
	return undef unless defined $r;
	return '404' if $r =~ m!^HTTP/1.\d 404!;
	return undef unless $r =~ /\x0d\x0a\x0d\x0a(.*)$/s;
	return $1;
}

# a FastCGI responder that answers with the file PHP-FPM would run: the
# SCRIPT_FILENAME it gets, or with cgi.fix_pathinfo, the first existing file
# when its last parts are taken off; "no script" without SCRIPT_FILENAME

sub fastcgi_daemon {
	my ($port, $dir) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		my ($params, $id, %env) = ('', 1);

		while (1) {
			my $h = readn($client, 8);
			last unless defined $h;
			my ($type, $len, $pad);
			(undef, $type, $id, $len, $pad) = unpack('CCnnC', $h);
			my $body = readn($client, $len + $pad);
			last unless defined $body;
			$body = substr($body, 0, $len);
			$params .= $body if $type == 4;
			last if $type == 5 && $len == 0;
		}

		while (length $params) {
			my @l;
			for (1 .. 2) {
				my $n = unpack('C', $params);
				if ($n & 0x80) {
					$n = unpack('N', $params) & 0x7fffffff;
					substr($params, 0, 4) = '';
				} else {
					substr($params, 0, 1) = '';
				}
				push @l, $n;
			}
			my $name = substr($params, 0, $l[0], '');
			$env{$name} = substr($params, 0, $l[1], '');
		}

		my $out = 'no script';
		if (defined(my $f = $env{SCRIPT_FILENAME})) {
			$f =~ s!/[^/]*$!! while length $f && !-f $f;
			$out = length $f ? "runs $f" : 'not found';
			$out =~ s!\Q$dir\E/!!;
		}

		my $stdout = "Content-Type: text/plain\r\n\r\n$out";
		print $client pack('CCnnCx', 1, 6, $id, length $stdout, 0) . $stdout
			. pack('CCnnCx', 1, 6, $id, 0, 0)
			. pack('CCnnCx', 1, 3, $id, 8, 0) . pack('NCx3', 0, 0);
		close $client;
	}
}

sub readn {
	my ($s, $n) = @_;
	my $buf = '';
	while (length $buf < $n) {
		my $got = $s->sysread($buf, $n - length $buf, length $buf);
		return undef unless $got;
	}
	return $buf;
}

###############################################################################
