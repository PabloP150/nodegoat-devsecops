# shellcheck shell=bash
# fix/librerias-js: librerias vendorizadas que el SCA no ve (solo las detecta ZAP 10003)
esperar "jQuery servido es 3.7.1 (no 1.10.2)" "$(curl -sS "$B/vendor/jquery.min.js" | head -c 40)" 'jQuery v3\.7\.1'
esperar "Bootstrap servido es 3.4.1 (no 3.0.0)" "$(curl -sS "$B/vendor/bootstrap/bootstrap.js" | head -c 40)" 'Bootstrap v3\.4\.1'
