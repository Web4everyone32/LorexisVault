# scripts/package.py gives the macros and the finished tree.
Name: lorexis-vault
Version: %{app_version}
Release: 1
Summary: Offline password and secrets manager (experimental)
License: Apache-2.0
URL: https://github.com/Web4everyone32/LorexisVault
Vendor: LorexisVault contributors
Group: Applications/System
Recommends: gtk3

# The files are finished: stripping would cut the archive off the program.
%global __os_install_post %{nil}
%global debug_package %{nil}
%global _build_id_links none
# The libraries inside are for this program only.
%global __provides_exclude_from ^/usr/lib/lorexis-vault/.*$
# The theme plugins use GTK where it is present, and are skipped elsewhere.
%global __requires_exclude_from ^.*/platformthemes/.*$
%global __requires_exclude ^(%{bundled})

%description
LorexisVault keeps passwords and secure notes in an encrypted vault file on
this computer. It works offline and has no account or telemetry. This is
experimental software without an external security audit.

%install
cp -a %{tree}/. %{buildroot}/

%files
%defattr(-,root,root)
/usr/bin/lorexis-vault
/usr/lib/lorexis-vault
/usr/share/applications/LorexisVault.desktop
/usr/share/icons/hicolor/*/apps/lorexis-vault.png
%license /usr/share/licenses/lorexis-vault/LICENSE
%license /usr/share/licenses/lorexis-vault/third-party-notices.txt
