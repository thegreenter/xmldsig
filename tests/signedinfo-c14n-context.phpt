--TEST--
SignedInfo canonicalization keeps the namespaces and xml:* attributes of its ancestors
--FILE--
<?php

use Greenter\XMLSecLibs\XMLSecurityDSig;
use Greenter\XMLSecLibs\XMLSecurityKey;

require __DIR__.'/../vendor/autoload.php';

$docs = [
    'plain' => '<a><t/></a>',
    'default ns' => '<a xmlns="urn:d" xmlns:p="urn:p"><t/></a>',
    'redeclared' => '<a xmlns="urn:d" xmlns:p="urn:1"><b xmlns="" xmlns:p="urn:2"><t/></b></a>',
    'xml attributes' => '<a xml:lang="es" xml:space="preserve"><b xml:lang="en"><t/></b></a>',
    'xml id' => '<a xml:id="a1"><t/></a>',
    'unused outer ns' => '<a xmlns:p="urn:1" xmlns:q="urn:q" xml:base="http://x/a/"><p:b p:c="1" xmlns:p="urn:2" xml:base="b/"><t/></p:b></a>',
    'escaped' => '<a xmlns:p="urn:x&amp;y" xml:lang="a&lt;b"><t/></a>',
    'ds is other ns' => '<ds:a xmlns:ds="urn:other"><t/></ds:a>',
    'ds is default' => '<a xmlns="http://www.w3.org/2000/09/xmldsig#"><t/></a>',
];
// method => [exclusive, with comments]
$methods = [
    XMLSecurityDSig::C14N => [false, false],
    XMLSecurityDSig::C14N_COMMENTS => [false, true],
    XMLSecurityDSig::EXC_C14N => [true, false],
    XMLSecurityDSig::EXC_C14N_COMMENTS => [true, true],
];

$pem = file_get_contents(__DIR__.'/certificate.pem');
foreach ($docs as $name => $xml) {
    $ok = true;
    foreach ($methods as $method => [$exclusive, $comments]) {
        $doc = new DOMDocument();
        $doc->loadXML($xml);
        $key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, ['type' => 'private']);
        $key->loadKey($pem);

        $dsig = new XMLSecurityDSig();
        $dsig->setCanonicalMethod($method);
        $dsig->addReference($doc, XMLSecurityDSig::SHA256, [XMLSecurityDSig::ENVELOPED], ['force_uri' => true]);
        $dsig->sign($key, $doc->getElementsByTagName('t')->item(0));

        // Canonicalized in place by libxml, as any other implementation would do.
        $ds = XMLSecurityDSig::XMLDSIGNS;
        $expected = $doc->getElementsByTagNameNS($ds, 'SignedInfo')->item(0)->C14N($exclusive, $comments);
        $value = base64_decode($doc->getElementsByTagNameNS($ds, 'SignatureValue')->item(0)->textContent);

        $ok = $ok && openssl_verify($expected, $value, $pem, 'SHA256') === 1;

        $verifier = new XMLSecurityDSig();
        $verifier->locateSignature($doc);
        $ok = $ok && $verifier->canonicalizeSignedInfo() === $expected;
    }
    echo $name, ': ', $ok ? 'OK' : 'FAIL', "\n";
}
?>
--EXPECT--
plain: OK
default ns: OK
redeclared: OK
xml attributes: OK
xml id: OK
unused outer ns: OK
escaped: OK
ds is other ns: OK
ds is default: OK
