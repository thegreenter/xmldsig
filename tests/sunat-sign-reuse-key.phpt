--TEST--
Sunat SignedXml reuses the private key until the certificate changes
--FILE--
<?php

use Greenter\XMLSecLibs\Sunat\SignedXml;

require __DIR__.'/../vendor/autoload.php';

$pem = file_get_contents(__DIR__.'/certificate.pem');
$xml = file_get_contents(__DIR__.'/invoice.xml');

$pkey = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
$csr = openssl_csr_new(['commonName' => 'other'], $pkey);
openssl_x509_export(openssl_csr_sign($csr, null, $pkey, 1), $otherCert);
openssl_pkey_export($pkey, $otherKey);
$otherPem = $otherKey.$otherCert;

// A subclass keeps control of its own serialization.
class SignerWithResource extends SignedXml
{
    public $resource;

    public function __sleep()
    {
        return ['privateKey', 'publicKey', 'keyAlgorithm', 'digestAlgorithm', 'canonicalMethod'];
    }
}

function verifiesWith($signed, $cert)
{
    $verifier = new SignedXml();
    $verifier->setCertificate($cert);

    return $verifier->verifyXml($signed);
}

$signer = new SignedXml();
$signer->setCertificate($pem);
$first = $signer->signXml($xml);
var_dump($first === $signer->signXml($xml));
var_dump(verifiesWith($first, $pem));

// A new certificate replaces the loaded key.
$signer->setCertificate($otherPem);
$second = $signer->signXml($xml);
var_dump(verifiesWith($second, $otherPem), verifiesWith($second, $pem));

// The signer can still be serialized after signing.
$copy = unserialize(serialize($signer));
var_dump($copy->signXml($xml) === $second);

$custom = new SignerWithResource();
$custom->setCertificate($pem);
$custom->resource = function () {};
var_dump($custom->signXml($xml) === $first);
var_dump(unserialize(serialize($custom))->signXml($xml) === $first);
?>
--EXPECT--
bool(true)
bool(true)
bool(true)
bool(false)
bool(true)
bool(true)
bool(true)
