# Platform detection based on PR #1 by @0xVavaldi

CC = cc
AR = ar
RANLIB = ranlib
TOPDIR := $(shell pwd)

# ---- Platform detection ----
UNAME_S := $(shell uname -s)
UNAME_M := $(shell uname -m)
# Debian/Ubuntu keep system archives under /usr/lib/<triplet>; empty elsewhere.
MULTIARCH := $(shell $(CC) -print-multiarch 2>/dev/null)

# Architecture defines
ifeq ($(UNAME_M),x86_64)
  ARCHOPT = -DINTEL
else ifeq ($(UNAME_M),i386)
  ARCHOPT = -DINTEL
else ifeq ($(UNAME_M),i686)
  ARCHOPT = -DINTEL
else ifeq ($(UNAME_M),ppc64le)
  ARCHOPT = -DPOWERPC
else ifeq ($(UNAME_M),ppc64)
  ARCHOPT = -DPOWERPC
else
  ARCHOPT =
endif

# OS-specific flags
ifeq ($(UNAME_S),Darwin)
  OSOPT = -DMACOSX
  LIBSEARCH = . /opt/local/lib /usr/local/lib /usr/lib
  LDEXTRA =
  INCEXTRA = -I/opt/local/include
else ifeq ($(UNAME_S),FreeBSD)
  OSOPT =
  LIBSEARCH = . /usr/local/lib /usr/lib
  LDEXTRA = -Wl,--allow-multiple-definition
  INCEXTRA = -I/usr/local/include
else
  # Linux and others
  OSOPT =
  LIBSEARCH = . /usr/lib/$(MULTIARCH) /usr/local/lib /usr/lib
  LDEXTRA = -ldl
  INCEXTRA = -I/usr/local/include
endif

# GCC needs -fgnu89-inline to emit out-of-line copies of inline functions
ifneq ($(UNAME_S),Darwin)
  OSOPT += -fgnu89-inline
endif

CFLAGS = -fomit-frame-pointer -pthread -O3 $(ARCHOPT) $(OSOPT) $(INCEXTRA) -I.
LDFLAGS = -pthread -O3

# Static libraries (expected in current directory or subdirectories).
#
# $(COMPRESS) is zlib, liblzma and libbzip2, used by the 7ZIP (e1000) verifier
# to decompress an archive stream and check its CRC32. Without that check the
# verifier can only test AES padding, which at a small pad size is a few bits
# wide and confirms wrong passwords.
#
# Static is PREFERRED, not required. On the release build host these archives
# are staged in the tree, so the shipped binary carries no runtime dependency
# on them -- that is why they are named as paths rather than -lz -llzma -lbz2,
# since -l would prefer the shared object.
#
# A fresh clone has none of them staged, and zlib/liblzma/libbzip2 are system
# libraries that `make deps` deliberately does not build. So each is resolved
# in turn: an archive in the source tree, then one in the system library
# directories, and failing both the ordinary -l form. That makes a clean clone
# build with no manual setup while keeping the fully static release link.
#
# Override explicitly if you want to force one or the other:
#   make COMPRESS='-lz -llzma -lbz2'                    # dynamic
#   make COMPRESS='/path/to/libz.a /path/to/liblzma.a /path/to/libbz2.a'
pick_lib = $(firstword $(wildcard $(addsuffix /$(1),$(LIBSEARCH))) -l$(2))

COMPRESS = $(call pick_lib,libz.a,z) $(call pick_lib,liblzma.a,lzma) $(call pick_lib,libbz2.a,bz2)
LIBS = libssl.a libcrypto.a libsph.a libmhash.a librhash.a md6.a \
       gosthash/gost2012/gost2012.a bcrypt-master/bcrypt.a \
       argon2/argon2.a libJudy.a $(COMPRESS)

# yescrypt (object files, not a .a archive)
YESCRYPT_OBJS = yescrypt/yescrypt-common.o yescrypt/yescrypt-opt.o \
                yescrypt/sha256.o yescrypt/insecure_memzero.o

HX_OBJS = hx_lib.o hx_ast.o hx_compile.o hx_vm.o hx_func.o hx.tab.o hx.lex.o

# Encoding conversions: UTF-8 <-> UTF-16, UTF-7, and the CP1251/CP1252 tables,
# shared verbatim with mdxfind. These replaced iconv rather than wrapping it.
# iconv's //IGNORE silently DROPPED what it could not convert, so a malformed
# candidate was shortened and hashed instead of refused; glibc and macOS
# libiconv disagreed on what //IGNORE returned, so the same candidate was
# accepted on one platform and skipped on the other; and glibc's iconv dlopens
# its gconv modules at runtime, which in a static binary reads a wild address
# on any host whose glibc differs from the build host's. These decode through
# utf8_to_utf32(), so they agree with the -8 rule engine on every boundary
# condition by construction, and they return a length or an error, never a
# partial result.
ENCODING_OBJS = ruleproc32.o classify_utf8.o

OBJS = hashpipe.o yarn.o myprogress.o crypt-des.o userdef.o $(HX_OBJS) \
       $(ENCODING_OBJS)

# argon2 fill-block selection: SSE on x86_64, portable ref elsewhere
ifeq ($(UNAME_M),x86_64)
  ARGON2_FILL_SRC = opt.c
  ARGON2_FILL_OBJ = opt.o
else ifeq ($(UNAME_M),amd64)
  ARGON2_FILL_SRC = opt.c
  ARGON2_FILL_OBJ = opt.o
else
  ARGON2_FILL_SRC = ref.c
  ARGON2_FILL_OBJ = ref.o
endif

all: hashpipe bertillon

yarn.o: yarn.c yarn.h
	$(CC) $(CFLAGS) -c yarn.c

myprogress.o: myprogress.c
	$(CC) $(CFLAGS) -c myprogress.c

crypt-des.o: crypt-des.c
	$(CC) $(CFLAGS) -c crypt-des.c

# hx_types.h holds the hx functions hashpipe, mdxfind and mdindex share. One
# source file per program includes it, and make does not follow includes.
hashpipe.o: hashpipe.c bertillon.h hx_types.h hx_vm.h
	$(CC) $(CFLAGS) -c hashpipe.c

# user-defined hash type loader (hx-based).  Built without
# -DUSERDEF_HAVE_CODEGEN: the codegen catalog is mdxfind-only.
userdef.o: userdef.c userdef.h hx_vm.h
	$(CC) $(CFLAGS) -c userdef.c

# hx language objects (pre-generated lex/yacc sources included)
hx_lib.o: hx.c hx_ast.h hx_vm.h hx.tab.h
	$(CC) $(CFLAGS) -c hx.c -o hx_lib.o

hx_ast.o: hx_ast.c hx_ast.h
	$(CC) $(CFLAGS) -c hx_ast.c

hx_compile.o: hx_compile.c hx_ast.h hx_vm.h
	$(CC) $(CFLAGS) -c hx_compile.c

hx_vm.o: hx_vm.c hx_vm.h
	$(CC) $(CFLAGS) -c hx_vm.c

hx_func.o: hx_func.c hx_vm.h hx_conv_tables.h
	$(CC) $(CFLAGS) -c hx_func.c

hx.tab.o: hx.tab.c hx_ast.h
	$(CC) $(CFLAGS) -c hx.tab.c

hx.lex.o: hx.lex.c hx.tab.h
	$(CC) $(CFLAGS) -c hx.lex.c

# Encoding conversions (see ENCODING_OBJS above)
ruleproc32.o: ruleproc32.c ruleproc32.h rule_ops.h latin_case.h combining.h \
              classify_utf8.h
	$(CC) $(CFLAGS) -c ruleproc32.c

classify_utf8.o: classify_utf8.c classify_utf8.h
	$(CC) $(CFLAGS) -c classify_utf8.c

argon2/argon2.a:
	cd argon2 && $(CC) $(CFLAGS) -c argon2.c core.c encoding.c thread.c $(ARGON2_FILL_SRC) && \
	$(CC) $(CFLAGS) -c -o blake2b.o blake2/blake2b.c && \
	$(AR) rcs argon2.a argon2.o core.o encoding.o thread.o $(ARGON2_FILL_OBJ) blake2b.o

hashpipe: $(OBJS) argon2/argon2.a
	$(CC) $(LDFLAGS) -o hashpipe $(OBJS) $(YESCRYPT_OBJS) $(LIBS) $(LDEXTRA)

# bertillon is hashpipe under another name: same binary, selected by argv[0].
# A symlink and not a copy, so the two can never be different builds.
bertillon: hashpipe
	ln -sf hashpipe bertillon

clean:
	rm -f hashpipe bertillon $(OBJS) hx_lib.o
	rm -f argon2/*.o argon2/argon2.a

distclean: clean
	rm -rf deps

# ======================================================================
# Optional: pull and build all dependencies from original sources
# Usage: make deps
#
# Each library is cloned from its authoritative repository and pinned
# to a specific tag or commit hash.  After checkout, the commit hash
# is verified — the build aborts if it does not match.
#
# Built artifacts (.a archives and headers) are copied into the
# hashpipe source tree so that "make" finds them without additional
# configuration.
#
# Requires: git, a C compiler, make, and autotools (for mhash/Judy).
# ======================================================================

DEPDIR = $(TOPDIR)/deps

# ---- Pinned versions ----
# OpenSSL 1.1.1w  — last public release of the 1.1.1 LTS branch
OPENSSL_REPO   = https://github.com/openssl/openssl.git
OPENSSL_TAG    = OpenSSL_1_1_1w
OPENSSL_COMMIT = e04bd3433fd84e1861bf258ea37928d9845e6a86

# sphlib (Thomas Pornin) — SHA-3 candidates and classic hashes
SPHLIB_REPO    = https://github.com/pornin/sphlib.git
SPHLIB_COMMIT  = 15b6b8d8f3e4a43c58ba102d712fa6b8a3317035

# libmhash 0.9.9.9 (Distrotech mirror of SourceForge canonical)
MHASH_REPO     = https://github.com/Distrotech/mhash.git
MHASH_BRANCH   = distrotech-mhash
MHASH_COMMIT   = d8cb1ed69b146d5001de1e083a44c12dc50d2e89

# RHash 1.4.6 — latest stable release
RHASH_REPO     = https://github.com/rhash/RHash.git
RHASH_TAG      = v1.4.6
RHASH_COMMIT   = 6562de382954d9893442b89b0e8b5c513eea6a88

# MD6 reference implementation (Ron Rivest, MIT) via retter collection
MD6_REPO       = https://github.com/brandondahler/retter.git
MD6_COMMIT     = eaba612ef34c35ac6cce6a1778e91908ec62bd0e

# Streebog / GOST R 34.11-2012 (Markku-Juhani O. Saarinen)
# Core primitives from brutus (CAESAR test framework); streebog.c/streebog.h
# wrapper from stricat (not on GitHub) bundled in gosthash/gost2012/
STREEBOG_REPO  = https://github.com/mjosaarinen/brutus.git
STREEBOG_COMMIT = 04509d7c9009015fc13ffcc49324e4bbcaa569ec

# crypt_blowfish / bcrypt (Openwall) — tag 1.3
BCRYPT_REPO    = https://github.com/openwall/crypt_blowfish.git
BCRYPT_TAG     = CRYPT_BLOWFISH_1_3
BCRYPT_COMMIT  = 3354bb81eea489e972b0a7c63231514ab34f73a0

# libJudy (netdata fork of HP's Judy arrays) — v1.0.5-netdata2
JUDY_REPO      = https://github.com/netdata/libjudy.git
JUDY_TAG       = v1.0.5-netdata2
JUDY_COMMIT    = 777c9f4a8faf3f524d0afa39fb4577876b6b646d

# yescrypt 1.1.0 (Openwall — Colin Percival / Alexander Peslyak)
YESCRYPT_REPO  = https://github.com/openwall/yescrypt.git
YESCRYPT_TAG   = YESCRYPT_1_1_0
YESCRYPT_COMMIT = 0731cce8fdd1636f0bd6b7ce742e0d2a2154c6e0

deps: dep-openssl dep-sphlib dep-mhash dep-rhash dep-md6 dep-streebog dep-bcrypt dep-judy dep-yescrypt
	@echo ""
	@echo "All dependencies built. Run 'make' to build hashpipe."

# ---- OpenSSL ----
dep-openssl:
	@echo "==> OpenSSL ($(OPENSSL_TAG))"
	@if [ -f $(TOPDIR)/libssl.a ] && [ -f $(TOPDIR)/libcrypto.a ]; then echo "  already built, skipping"; exit 0; fi; \
	set -e; \
	mkdir -p $(DEPDIR); \
	git clone --depth 1 --branch $(OPENSSL_TAG) $(OPENSSL_REPO) $(DEPDIR)/openssl; \
	GOT=$$(cd $(DEPDIR)/openssl && git rev-parse HEAD); \
	if [ "$$GOT" != "$(OPENSSL_COMMIT)" ]; then \
		echo "ERROR: OpenSSL HEAD $$GOT != expected $(OPENSSL_COMMIT)"; exit 1; \
	fi; \
	echo "  verified $$GOT"; \
	cd $(DEPDIR)/openssl && \
	./config no-shared no-dso no-engine no-tests && \
	$(MAKE) build_libs; \
	cp $(DEPDIR)/openssl/libssl.a $(TOPDIR)/; \
	cp $(DEPDIR)/openssl/libcrypto.a $(TOPDIR)/; \
	mkdir -p $(TOPDIR)/openssl; \
	cp -r $(DEPDIR)/openssl/include/openssl/* $(TOPDIR)/openssl/; \
	echo "  libssl.a + libcrypto.a installed"

# ---- sphlib ----
dep-sphlib:
	@echo "==> sphlib ($(SPHLIB_COMMIT))"
	@if [ -f $(TOPDIR)/libsph.a ]; then echo "  already built, skipping"; exit 0; fi; \
	set -e; \
	mkdir -p $(DEPDIR); \
	git clone $(SPHLIB_REPO) $(DEPDIR)/sphlib; \
	GOT=$$(cd $(DEPDIR)/sphlib && git rev-parse HEAD); \
	if [ "$$GOT" != "$(SPHLIB_COMMIT)" ]; then \
		echo "ERROR: sphlib HEAD $$GOT != expected $(SPHLIB_COMMIT)"; exit 1; \
	fi; \
	echo "  verified $$GOT"; \
	cd $(DEPDIR)/sphlib/c && \
	SPH_SRCS=$$(ls *.c | grep -v '^test_' | grep -v '^hsum' | grep -v '^speed' \
		| grep -v 'sha3nist' | grep -v '^utest' | grep -v '_helper\.c') && \
	$(CC) -O3 -w -fno-strict-aliasing -c $$SPH_SRCS && \
	$(AR) rcs libsph.a *.o; \
	cp $(DEPDIR)/sphlib/c/libsph.a $(TOPDIR)/; \
	cp $(DEPDIR)/sphlib/c/sph_*.h $(TOPDIR)/; \
	echo "  libsph.a installed"

# ---- libmhash ----
dep-mhash:
	@echo "==> libmhash ($(MHASH_COMMIT))"
	@if [ -f $(TOPDIR)/libmhash.a ]; then echo "  already built, skipping"; exit 0; fi; \
	set -e; \
	mkdir -p $(DEPDIR); \
	git clone --branch $(MHASH_BRANCH) $(MHASH_REPO) $(DEPDIR)/mhash; \
	GOT=$$(cd $(DEPDIR)/mhash && git rev-parse HEAD); \
	if [ "$$GOT" != "$(MHASH_COMMIT)" ]; then \
		echo "ERROR: libmhash HEAD $$GOT != expected $(MHASH_COMMIT)"; exit 1; \
	fi; \
	echo "  verified $$GOT"; \
	cd $(DEPDIR)/mhash && \
	autoreconf -i && \
	./configure --enable-static --disable-shared && \
	$(MAKE); \
	cp $(DEPDIR)/mhash/lib/.libs/libmhash.a $(TOPDIR)/; \
	cp $(DEPDIR)/mhash/include/mhash.h $(TOPDIR)/; \
	cp -r $(DEPDIR)/mhash/include/mutils $(TOPDIR)/; \
	echo "  libmhash.a installed"

# ---- librhash ----
dep-rhash:
	@echo "==> RHash ($(RHASH_TAG))"
	@if [ -f $(TOPDIR)/librhash.a ]; then echo "  already built, skipping"; exit 0; fi; \
	set -e; \
	mkdir -p $(DEPDIR); \
	git clone --depth 1 --branch $(RHASH_TAG) $(RHASH_REPO) $(DEPDIR)/rhash; \
	GOT=$$(cd $(DEPDIR)/rhash && git rev-parse HEAD); \
	if [ "$$GOT" != "$(RHASH_COMMIT)" ]; then \
		echo "ERROR: RHash HEAD $$GOT != expected $(RHASH_COMMIT)"; exit 1; \
	fi; \
	echo "  verified $$GOT"; \
	cd $(DEPDIR)/rhash && \
	./configure --enable-lib-static && \
	cd librhash && \
	$(MAKE) lib-static; \
	cp $(DEPDIR)/rhash/librhash/librhash.a $(TOPDIR)/; \
	cp $(DEPDIR)/rhash/librhash/rhash.h $(TOPDIR)/; \
	cp $(DEPDIR)/rhash/librhash/rhash_torrent.h $(TOPDIR)/; \
	echo "  librhash.a installed"

# ---- md6 ----
dep-md6:
	@echo "==> MD6 (Rivest reference impl)"
	@if [ -f $(TOPDIR)/md6.a ]; then echo "  already built, skipping"; exit 0; fi; \
	set -e; \
	mkdir -p $(DEPDIR); \
	git clone $(MD6_REPO) $(DEPDIR)/retter; \
	GOT=$$(cd $(DEPDIR)/retter && git rev-parse HEAD); \
	if [ "$$GOT" != "$(MD6_COMMIT)" ]; then \
		echo "ERROR: MD6/retter HEAD $$GOT != expected $(MD6_COMMIT)"; exit 1; \
	fi; \
	echo "  verified $$GOT"; \
	cd $(DEPDIR)/retter/MD6 && \
	$(CC) -O3 -w -fcommon -c md6_compress.c md6_mode.c && \
	$(AR) rcs md6.a md6_compress.o md6_mode.o; \
	cp $(DEPDIR)/retter/MD6/md6.a $(TOPDIR)/; \
	cp $(DEPDIR)/retter/MD6/md6.h $(TOPDIR)/; \
	echo "  md6.a installed"

# ---- Streebog / GOST R 34.11-2012 ----
# Core primitives (sbob_pi64.c, sbob_tab64.c, stribob.h) from mjosaarinen/brutus.
# Standalone hash wrapper (streebog.c, streebog.h) from Saarinen's stricat,
# bundled in gosthash/gost2012/ (not published on GitHub).
dep-streebog:
	@echo "==> Streebog ($(STREEBOG_COMMIT))"
	@if [ -f $(TOPDIR)/gosthash/gost2012/gost2012.a ]; then echo "  already built, skipping"; exit 0; fi; \
	set -e; \
	mkdir -p $(DEPDIR); \
	git clone $(STREEBOG_REPO) $(DEPDIR)/brutus; \
	GOT=$$(cd $(DEPDIR)/brutus && git rev-parse HEAD); \
	if [ "$$GOT" != "$(STREEBOG_COMMIT)" ]; then \
		echo "ERROR: brutus HEAD $$GOT != expected $(STREEBOG_COMMIT)"; exit 1; \
	fi; \
	echo "  verified $$GOT"; \
	mkdir -p $(TOPDIR)/gosthash/gost2012; \
	cp $(DEPDIR)/brutus/crypto_aead_round1/stribob192r1/ref/sbob_pi64.c $(TOPDIR)/gosthash/gost2012/; \
	cp $(DEPDIR)/brutus/crypto_aead_round1/stribob192r1/ref/sbob_tab64.c $(TOPDIR)/gosthash/gost2012/; \
	cp $(DEPDIR)/brutus/crypto_aead_round1/stribob192r1/ref/stribob.h $(TOPDIR)/gosthash/gost2012/; \
	cd $(TOPDIR)/gosthash/gost2012 && \
	$(CC) -O3 -w -c sbob_pi64.c sbob_tab64.c streebog.c && \
	$(AR) rcs gost2012.a sbob_pi64.o sbob_tab64.o streebog.o; \
	echo "  gost2012.a built"

# ---- bcrypt (Openwall crypt_blowfish) ----
dep-bcrypt:
	@echo "==> crypt_blowfish ($(BCRYPT_TAG))"
	@if [ -f $(TOPDIR)/bcrypt-master/bcrypt.a ]; then echo "  already built, skipping"; exit 0; fi; \
	set -e; \
	mkdir -p $(DEPDIR); \
	git clone --depth 1 --branch $(BCRYPT_TAG) $(BCRYPT_REPO) $(DEPDIR)/crypt_blowfish; \
	GOT=$$(cd $(DEPDIR)/crypt_blowfish && git rev-parse HEAD); \
	if [ "$$GOT" != "$(BCRYPT_COMMIT)" ]; then \
		echo "ERROR: crypt_blowfish HEAD $$GOT != expected $(BCRYPT_COMMIT)"; exit 1; \
	fi; \
	echo "  verified $$GOT"; \
	cd $(DEPDIR)/crypt_blowfish && \
	$(CC) -O3 -w -c crypt_blowfish.c crypt_gensalt.c wrapper.c && \
	$(AR) rcs bcrypt.a crypt_blowfish.o crypt_gensalt.o wrapper.o; \
	mkdir -p $(TOPDIR)/bcrypt-master; \
	cp $(DEPDIR)/crypt_blowfish/bcrypt.a $(TOPDIR)/bcrypt-master/; \
	echo "  bcrypt.a installed"

# ---- libJudy ----
dep-judy:
	@echo "==> libJudy ($(JUDY_TAG))"
	@if [ -f $(TOPDIR)/libJudy.a ]; then echo "  already built, skipping"; exit 0; fi; \
	set -e; \
	mkdir -p $(DEPDIR); \
	git clone --depth 1 --branch $(JUDY_TAG) $(JUDY_REPO) $(DEPDIR)/libjudy; \
	GOT=$$(cd $(DEPDIR)/libjudy && git rev-parse HEAD); \
	if [ "$$GOT" != "$(JUDY_COMMIT)" ]; then \
		echo "ERROR: libJudy HEAD $$GOT != expected $(JUDY_COMMIT)"; exit 1; \
	fi; \
	echo "  verified $$GOT"; \
	cd $(DEPDIR)/libjudy && \
	autoreconf -i && \
	./configure --enable-static --disable-shared && \
	mkdir -p doc/man/man3 && \
	$(MAKE); \
	cp $(DEPDIR)/libjudy/src/obj/.libs/libJudy.a $(TOPDIR)/; \
	cp $(DEPDIR)/libjudy/src/Judy.h $(TOPDIR)/; \
	echo "  libJudy.a installed"

# ---- yescrypt ----
dep-yescrypt:
	@echo "==> yescrypt ($(YESCRYPT_TAG))"
	@if [ -f $(TOPDIR)/yescrypt/yescrypt-opt.o ]; then echo "  already built, skipping"; exit 0; fi; \
	set -e; \
	mkdir -p $(DEPDIR); \
	git clone --depth 1 --branch $(YESCRYPT_TAG) $(YESCRYPT_REPO) $(DEPDIR)/yescrypt; \
	GOT=$$(cd $(DEPDIR)/yescrypt && git rev-parse HEAD); \
	if [ "$$GOT" != "$(YESCRYPT_COMMIT)" ]; then \
		echo "ERROR: yescrypt HEAD $$GOT != expected $(YESCRYPT_COMMIT)"; exit 1; \
	fi; \
	echo "  verified $$GOT"; \
	cd $(DEPDIR)/yescrypt && \
	$(CC) -O3 -w -DSKIP_MEMZERO -c yescrypt-opt.c yescrypt-common.c sha256.c insecure_memzero.c; \
	mkdir -p $(TOPDIR)/yescrypt; \
	cp $(DEPDIR)/yescrypt/yescrypt-opt.o $(TOPDIR)/yescrypt/; \
	cp $(DEPDIR)/yescrypt/yescrypt-common.o $(TOPDIR)/yescrypt/; \
	cp $(DEPDIR)/yescrypt/sha256.o $(TOPDIR)/yescrypt/; \
	cp $(DEPDIR)/yescrypt/insecure_memzero.o $(TOPDIR)/yescrypt/; \
	cp $(DEPDIR)/yescrypt/yescrypt.h $(TOPDIR)/yescrypt/; \
	echo "  yescrypt objects installed"

.PHONY: all clean distclean deps \
        dep-openssl dep-sphlib dep-mhash dep-rhash dep-md6 \
        dep-streebog dep-bcrypt dep-judy dep-yescrypt

# Man pages. Source only -- man renders per terminal width, locale and
# encoding, and every packager expects roff and compresses it itself.
PREFIX ?= /usr/local
MANDIR ?= $(PREFIX)/share/man

install-man:
	install -d $(DESTDIR)$(MANDIR)/man1
	install -m 644 man/man1/*.1 $(DESTDIR)$(MANDIR)/man1/
