# The program: the sender and the two kinds of collector, plain Python (standard library only).
{ runCommand }:
runCommand "fleet-reporter" { } ''
  mkdir -p $out/libexec
  cp -r ${../src} $out/libexec/fleet-reporter
''
