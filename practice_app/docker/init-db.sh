#!/bin/sh
# The app gets an ordinary account. SQL loopholes must not reach superuser features.
set -e
psql -v ON_ERROR_STOP=1 -U postgres <<SQL
CREATE ROLE clinic LOGIN PASSWORD 'lab-only' NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE DATABASE clinic OWNER clinic;
CREATE DATABASE clinic_test_1 OWNER clinic;
CREATE DATABASE clinic_test_2 OWNER clinic;
CREATE DATABASE clinic_test_3 OWNER clinic;
SQL
