---
layout: default
title: Remove a root CA from Java cacerts
description: "Audit the root certificates in a Java cacerts trust store, then back it up and remove a CA, or create a separate trust store for one application."
parent: Guides
nav_label: "Java cacerts"
nav_order: 2
---

# How to distrust a root CA in Java's cacerts
{: .no_toc }

Java's default TLS trust manager uses its own trust store. To distrust a CA, first update the JDK that runs your application. If the CA is still there and you need to remove it, back up the trust store that the application loads and preview the change with [trustprune](install.md).

## Why an operating system update may not change Java

The JDK keeps trusted certificates in `lib/security/cacerts` under its installation directory. A standalone JDK can ship that file separately from the operating system's certificates, so a change to the system CA bundle doesn't necessarily change what Java trusts. Some Linux distributions integrate Java with their own certificate packages. Check which JDK the application actually runs, especially when several JDKs are installed.

The default trust manager looks for certificates in this order, according to [Oracle's JSSE reference guide](https://docs.oracle.com/en/java/javase/21/security/java-secure-socket-extension-jsse-reference-guide.html):

1. The file named by the `javax.net.ssl.trustStore` system property, if set.
2. `lib/security/jssecacerts` in the Java installation, if that file exists.
3. `lib/security/cacerts` in the Java installation.

An application can also configure its own trust manager. Changing `cacerts` won't affect an application that uses a different trust store.

Set `JAVA_HOME` to the JDK used by the application. Then select the trust store Java loads by default:

```bash
"$JAVA_HOME/bin/java" -version
if [ -e "$JAVA_HOME/lib/security/jssecacerts" ]; then
  JAVA_CACERTS="$JAVA_HOME/lib/security/jssecacerts"
else
  JAVA_CACERTS="$JAVA_HOME/lib/security/cacerts"
fi
ls -l "$JAVA_CACERTS"
trustprune discover /path/to/other/applications
```

If the application sets `javax.net.ssl.trustStore`, set `JAVA_CACERTS` to that file instead, for example `JAVA_CACERTS=/path/to/app-truststore`. Check the application's launch options, services, and environment variables such as `JAVA_TOOL_OPTIONS`. Use the same selected store for every step below. Older Java releases may keep these files in `jre/lib/security/`. If the selected file is a symbolic link, check where it points before changing it. `trustprune discover` is read-only and can find additional Java trust stores under a directory.

## Update the JDK first

Install an update from your JDK vendor or Linux distribution that removes or blocks the CA. After updating, list the trust store again. If the update already blocks or removes the CA, you don't need a manual change. A later JDK update can replace `cacerts`, so recheck any manual change after updating.

## Audit the Java trust store

Use the `JAVA_CACERTS` path selected above for every command. This avoids inspecting one trust store and changing another.

```bash
trustprune list --app java --store "$JAVA_CACERTS" -v
```

Compare the full SHA-256 fingerprint in the output with the fingerprint published in the CA's advisory. Listing certificates doesn't change the trust store.

trustprune uses the default keystore password `changeit`. If your trust store has a different password, set `TRUSTPRUNE_JAVA_STOREPASS` in your environment before running these commands. trustprune reads JKS and PKCS#12 files using `keytool`.

## Prepare an allowlist and back up

An allowlist contains the certificates to **keep**. Every certificate that doesn't match is a candidate for removal. The following file is an example for a trust store that should keep only Amazon Root CA 1 and ISRG Root X1. Save your own list as `keep.json`, using the fingerprints from the trust store you audited:

```json
{
  "fingerprints": [
    "8ecde6884f3d87b1125ba31ac3fcb13d7016de7f57cc904fe1cb97c6ae98196e",
    "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6"
  ]
}
```

Back up the trust store, then preview the change:

> **Warning:** Removing one root can drop many more certificates from this Java trust store. Both `allowlist` and `create` also drop certificates on the [built-in blocklists](allowlists.md#blocklisted-certificates) and denylist, even when your allowlist names them. The `allowlist --dry-run` summary's **allowlisted but blocked** count shows how many certificates named in your allowlist would still be dropped for these reasons. The count is omitted if there are none.

```bash
JAVA_BACKUP=$(trustprune backup --app java --store "$JAVA_CACERTS")
echo "$JAVA_BACKUP"
trustprune allowlist --app java --store "$JAVA_CACERTS" --file keep.json --dry-run -v
```

Continue only if the backup succeeded and printed a path. Save that path for restoring the store. The preview marks certificates to keep or remove and doesn't change the trust store.

## Remove the CA or create a separate trust store

Choose one of these options.

**Change the existing trust store.** If the preview removes only the certificates you intend to remove, apply the same allowlist:

```bash
trustprune allowlist --app java --store "$JAVA_CACERTS" --file keep.json
trustprune list --app java --store "$JAVA_CACERTS" -v
```

**Create a separate trust store for one application.** `create` reads the source store and writes a new JKS file without changing the source. Choose an output path that doesn't already exist, because `create` can replace another file at that path.

```bash
trustprune create --file keep.json --app java --store "$JAVA_CACERTS" --format jks --out ./trusted.jks
trustprune list --app java --store ./trusted.jks -v
```

Start the application with that trust store:

```bash
"$JAVA_HOME/bin/java" -Djavax.net.ssl.trustStore="$PWD/trusted.jks" -Djavax.net.ssl.trustStoreType=JKS -jar app.jar
```

Java's default trust manager uses this file instead of the default trust store. Include every CA the application needs. If you set `TRUSTPRUNE_JAVA_STOREPASS`, use a nonempty password without leading or trailing whitespace: trustprune trims surrounding whitespace and uses `changeit` if the value is empty. To write PKCS#12 instead, use `--format pkcs12` and set `javax.net.ssl.trustStoreType` to `PKCS12`. For PKCS#12, also set `javax.net.ssl.trustStorePassword` to the password used to create the file: your custom `TRUSTPRUNE_JAVA_STOREPASS`, or `changeit` if you didn't set a custom password. Java doesn't read `TRUSTPRUNE_JAVA_STOREPASS`, and without the password it loads no certificates from a PKCS#12 trust store. A password passed on the command line can be visible to other users on the machine, so avoid passing a secret password that way; the application can instead set the system property before it initializes its trust manager.

## Verify or restore

Restart the Java application so it loads the changed trust store, and test the services it uses. You can also connect with the store the application uses. If you changed the existing trust store:

```bash
trustprune connect --app java --store "$JAVA_CACERTS" -v example.com
```

If you created a separate trust store, use that file instead (or the `.p12` file for PKCS#12):

```bash
trustprune connect --app java --store ./trusted.jks -v example.com
```

If you created a separate trust store, undo the change by restoring the application's previous `javax.net.ssl.trustStore` settings, or removing them if it used Java's default, and restarting the application. The original trust store was not changed.

If you changed the existing trust store in place, restore it from the backup path saved earlier. Check the restore before applying it:

```bash
trustprune restore --app java --store "$JAVA_CACERTS" --backup "$JAVA_BACKUP" --dry-run
trustprune restore --app java --store "$JAVA_CACERTS" --backup "$JAVA_BACKUP"
```

Restart the application after restoring so it loads the restored trust store.

If a JDK update has already removed or blocked the CA, don't restore an older backup without checking what it would bring back.

See [How to distrust a root CA in Python's certifi bundle](python-certifi-distrust-ca.md) for Python, [Check trust stores after a CA distrust](check-trust-stores-after-ca-distrust.md) for the operating system and other applications, and [Backup and restore](backup-restore.md#java) for more detail on Java backups.
