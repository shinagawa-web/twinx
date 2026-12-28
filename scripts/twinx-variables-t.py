#!/usr/bin/env python3

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TABLE = os.path.join(HERE, "..", "crates", "engine", "src", "nginx_variables.rs")
OUT = os.path.join(HERE, "..", "harness", "nginx-tests", "extra", "twinx_variable_names.t")

ENTRY = re.compile(
    r'NginxVariable \{ name: "([^"]+)", protocol: "([^"]+)", module: "([^"]+)", prefix: (true|false) \}'
)

PREFIX_SAMPLES = {
    "arg_": "a",
    "cookie_": "a",
    "http_": "x_a",
    "proxy_protocol_tlv_": "alpn",
    "sent_http_": "x_a",
    "sent_trailer_": "x_a",
    "upstream_cookie_": "a",
    "upstream_http_": "x_a",
    "upstream_trailer_": "x_a",
}

MODULES_DIR = "/usr/lib/nginx/modules"

DYNAMIC = {
    ("http", "geoip"): "ngx_http_geoip_module.so",
    ("stream", "geoip"): "ngx_stream_geoip_module.so",
}

LEFT_OUT = {}

STREAM_REFUSED = [
    "nope",
    "request_uri",
    "host",
    "uri",
    "arg_a",
    "http_x_a",
    "cookie_a",
    "upstream_http_x_a",
]


def table():
    with open(TABLE, encoding="utf-8") as fh:
        return [(n, p, m, x == "true") for n, p, m, x in ENTRY.findall(fh.read())]


def conf(name, protocol, module, prefix):
    ref = "$" + name + (PREFIX_SAMPLES[name] if prefix else "")
    return conf_ref(ref, protocol, module)


def conf_ref(ref, protocol, module):
    load = ""
    if (protocol, module) in DYNAMIC:
        load = f"load_module {MODULES_DIR}/{DYNAMIC[(protocol, module)]}; "
    if protocol == "http":
        return (load + "events { } http { %%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8080; "
                f"location / {{ return 200 {ref}; }} }} }}")
    return load + f"events {{ }} stream {{ server {{ listen 127.0.0.1:8090; return {ref}; }} }}"


def perl_string(s):
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"


HEADER = """#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use POSIX qw/ WNOHANG /;

my $t = Test::Nginx->new()->has(qw/http rewrite/)
	->plan(%d);

my @cases = (
"""

FOOTER = """);

my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;
my %right = ('read to the end' => 0, 'stopped' => 0);
my %total = ('read to the end' => 0, 'stopped' => 0);

while (my ($name, $conf, $expected) = splice @cases, 0, 3) {
	my $end = $expected eq 'read to the end' ? $expected : 'stopped';
	$total{$end}++;
	$right{$end}++ if is(check($t, $conf), $expected, $name);
}

note("$right{'read to the end'} of $total{'read to the end'} read to the end");
note("$right{'stopped'} of $total{'stopped'} stopped as nginx stops");

eval { $t->run(); } if $twinx;

sub check {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('nginx.conf', "%%TEST_GLOBALS%%\\ndaemon off;\\n$conf\\n");

	my $pid = fork();
	die "Unable to fork(): $!\\n" unless defined $pid;

	if ($pid == 0) {
		open STDOUT, '>', '/dev/null';
		open STDERR, '>', "$d/check.err";
		chdir $d;
		exec($Test::Nginx::NGINX, 'check', "$d/nginx.conf") if $twinx;
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'nginx.conf', '-e', 'error.log',
			'-t', '-q')
			or POSIX::_exit(127);
	}

	for (1 .. 1000) {
		if (waitpid($pid, WNOHANG) == $pid) {
			my $status = $?;
			return 'read to the end' if $status == 0;
			my ($said) = split /\\n/, $t->read_file('check.err');
			$said //= 'exit status ' . ($status >> 8);
			$said =~ s/\\Q$d\\E/<testdir>/g;
			$said =~ s/^(nginx: \\[emerg\\]|twinx:) //;
			return $said;
		}
		select undef, undef, undef, 0.01;
	}

	kill 'KILL', $pid;
	waitpid($pid, 0);
	return 'timed out';
}
"""


def main():
    rows = table()
    cases, left = [], []
    for name, protocol, module, prefix in rows:
        if (name, protocol) in LEFT_OUT:
            left.append((name, protocol, LEFT_OUT[(name, protocol)]))
            continue
        shown = "$" + name + (PREFIX_SAMPLES[name] if prefix else "")
        cases.append((f"{shown} in {protocol}", conf(name, protocol, module, prefix), "read to the end"))
    for name in STREAM_REFUSED:
        cases.append((f"${name} in stream, unknown there", conf_ref("$" + name, "stream", "core"),
                      f'unknown "{name}" variable'))
    body = "".join(f"\t{perl_string(n)},\n\t\t{perl_string(c)},\n\t\t{perl_string(e)},\n" for n, c, e in cases)
    with open(OUT, "w", encoding="utf-8") as fh:
        fh.write(HEADER % len(cases) + body + FOOTER)
    print(f"{len(cases)} cases: {len(cases) - len(STREAM_REFUSED)} of {len(rows)} variables "
          f"({len(left)} left out), {len(STREAM_REFUSED)} names refused in stream")
    if "-v" in sys.argv[1:]:
        for name, protocol, reason in left:
            print(f"left out: ${name} in {protocol}: {reason}")


if __name__ == "__main__":
    main()
