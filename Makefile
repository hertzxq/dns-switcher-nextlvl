CXX ?= g++
PKG_CONFIG ?= pkg-config
QT = Qt6Widgets Qt6Network Qt6DBus
CPPFLAGS += -Isrc $(shell $(PKG_CONFIG) --cflags $(QT))
CXXFLAGS += -std=c++20 -fPIC -Wall -Wextra -Wpedantic -MMD -MP
LDLIBS += $(shell $(PKG_CONFIG) --libs $(QT)) -pthread
CORE = $(addprefix build/,profiles.o probe.o transaction.o networkmanager.o)
BINDIR ?= $(HOME)/.local/bin
DATADIR ?= $(if $(XDG_DATA_HOME),$(XDG_DATA_HOME),$(HOME)/.local/share)
DESKTOP = org.ryoku.DnsSwitcher.desktop
ICON = org.ryoku.DnsSwitcher
ICON_SIZES = 16 32 48 128 256
ICONS = $(addprefix build/app-icons/,$(addsuffix .png,$(ICON_SIZES)))

.PHONY: all test clean install uninstall
all: build/dns-switcher $(ICONS)

build/dns-switcher: $(CORE) build/main.o build/profiledialog.o build/icons.o
	$(CXX) $(LDFLAGS) $^ $(LDLIBS) -o $@

build/tests: $(CORE) build/tests.o
	$(CXX) $(LDFLAGS) $^ $(LDLIBS) -o $@

build/tests.o: tests/tests.cpp | build
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@

build/profile-dialog-test: build/profile_dialog_test.o build/profiledialog.o build/profiles.o
	$(CXX) $(LDFLAGS) $^ $(LDLIBS) -o $@

build/profile_dialog_test.o: tests/profile_dialog.cpp | build
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@

build/render-icons: build/render_icons.o build/icons.o
	$(CXX) $(LDFLAGS) $^ $(LDLIBS) -o $@

build/render_icons.o: packaging/render_icons.cpp | build
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@

$(ICONS): build/app-icons/%.png: build/render-icons
	mkdir -p $(@D)
	$< $(@D) $*

build/%.o: src/%.cpp | build
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@

build:
	mkdir -p $@

test: build/tests build/profile-dialog-test
	sh tests/run.sh

install: build/dns-switcher $(ICONS)
	install -Dm755 $< "$(DESTDIR)$(BINDIR)/dns-switcher"
	install -Dm644 packaging/$(DESKTOP) "$(DESTDIR)$(DATADIR)/applications/$(DESKTOP)"
	set -e; for size in $(ICON_SIZES); do \
		install -Dm644 "build/app-icons/$$size.png" "$(DESTDIR)$(DATADIR)/icons/hicolor/$${size}x$$size/apps/$(ICON).png"; \
	done

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/dns-switcher" "$(DESTDIR)$(DATADIR)/applications/$(DESKTOP)"
	set -e; for size in $(ICON_SIZES); do \
		rm -f "$(DESTDIR)$(DATADIR)/icons/hicolor/$${size}x$$size/apps/$(ICON).png"; \
	done

clean:
	rm -rf build

-include $(wildcard build/*.d)
