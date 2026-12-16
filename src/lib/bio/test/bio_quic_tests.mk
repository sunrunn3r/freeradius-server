TARGET		:= bio_quic_tests$(E)
SOURCES		:= bio_quic_tests.c

TGT_LDLIBS	:= $(LIBS) $(OPENSSL_LIBS) $(GPERFTOOLS_LIBS)
TGT_LDFLAGS	:= $(LDFLAGS) $(OPENSSL_FLAGS) $(GPERFTOOLS_LDFLAGS)
TGT_PREREQS	:= libfreeradius-bio-tls$(L) libfreeradius-tls$(L) libfreeradius-bio$(L) $(LIBFREERADIUS_SERVER) $(LIBFREERADIUS_UTIL)

TGT_INSTALLDIR	:=
