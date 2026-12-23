from __future__ import annotations

from refinery.lib.asn1.compiler import compile_asn1
from refinery.lib.asn1.schema import ANY, OCTET_STRING, OID, Contains, SchemaType, SeqOf, declare

_x509 = compile_asn1("""
    PKIX1 DEFINITIONS EXPLICIT TAGS ::= BEGIN

        AlgorithmIdentifier ::= SEQUENCE {
            algorithm   OBJECT IDENTIFIER,
            parameters  ANY OPTIONAL
        }

        Time ::= CHOICE {
            utcTime     UTCTime,
            generalTime GeneralizedTime
        }

        AttributeTypeAndValue ::= SEQUENCE {
            type  OBJECT IDENTIFIER,
            value ANY
        }

        RDN ::= SET OF AttributeTypeAndValue

        Name ::= SEQUENCE OF RDN

        Validity ::= SEQUENCE {
            notBefore Time,
            notAfter  Time
        }

        SubjectPublicKeyInfo ::= SEQUENCE {
            algorithm        AlgorithmIdentifier,
            subjectPublicKey BIT STRING
        }

        Extension ::= SEQUENCE {
            extnID   OBJECT IDENTIFIER,
            critical BOOLEAN DEFAULT FALSE,
            extnValue OCTET STRING
        }

        Extensions ::= SEQUENCE OF Extension

        TBSCertificate ::= SEQUENCE {
            version         [0] EXPLICIT INTEGER DEFAULT 0,
            serialNumber    INTEGER,
            signature       AlgorithmIdentifier,
            issuer          Name,
            validity        Validity,
            subject         Name,
            subjectPublicKeyInfo SubjectPublicKeyInfo,
            issuerUniqueID  [1] IMPLICIT BIT STRING OPTIONAL,
            subjectUniqueID [2] IMPLICIT BIT STRING OPTIONAL,
            extensions      [3] EXPLICIT Extensions OPTIONAL
        }

        Certificate ::= SEQUENCE {
            tbsCertificate     TBSCertificate,
            signatureAlgorithm AlgorithmIdentifier,
            signatureValue     BIT STRING
        }

        RevokedCertificate ::= SEQUENCE {
            userCertificate   INTEGER,
            revocationDate    Time,
            crlEntryExtensions Extensions OPTIONAL
        }

        TBSCertList ::= SEQUENCE {
            version             INTEGER OPTIONAL,
            signature           AlgorithmIdentifier,
            issuer              Name,
            thisUpdate          Time,
            nextUpdate          Time OPTIONAL,
            revokedCertificates SEQUENCE OF RevokedCertificate OPTIONAL,
            crlExtensions       [0] EXPLICIT Extensions OPTIONAL
        }

        CertificateList ::= SEQUENCE {
            tbsCertList        TBSCertList,
            signatureAlgorithm AlgorithmIdentifier,
            signatureValue     BIT STRING
        }

        CertificationRequestInfo ::= SEQUENCE {
            version    INTEGER,
            subject    Name,
            subjectPKInfo SubjectPublicKeyInfo,
            attributes [0] IMPLICIT ANY OPTIONAL
        }

        CertificationRequest ::= SEQUENCE {
            certificationRequestInfo CertificationRequestInfo,
            signatureAlgorithm       AlgorithmIdentifier,
            signature                BIT STRING
        }

    END
""")

_rsa = compile_asn1("""
    PKCS1 DEFINITIONS EXPLICIT TAGS ::= BEGIN

        RSAPrivateKey ::= SEQUENCE {
            version         INTEGER,
            modulus         INTEGER,
            publicExponent  INTEGER,
            privateExponent INTEGER,
            prime1          INTEGER,
            prime2          INTEGER,
            exponent1       INTEGER,
            exponent2       INTEGER,
            coefficient     INTEGER
        }

        RSAPublicKey ::= SEQUENCE {
            modulus        INTEGER,
            publicExponent INTEGER
        }

        RSASSA-PSS-params ::= SEQUENCE {
            hashAlgorithm    [0] AlgorithmIdentifier OPTIONAL,
            maskGenAlgorithm [1] AlgorithmIdentifier OPTIONAL,
            saltLength       [2] INTEGER DEFAULT 20,
            trailerField     [3] INTEGER DEFAULT 1
        }

    END
""", externals=_x509)

_dsa = compile_asn1("""
    PKIX1Algorithms88 DEFINITIONS EXPLICIT TAGS ::= BEGIN

        Dss-Parms ::= SEQUENCE {
            p INTEGER,
            q INTEGER,
            g INTEGER
        }

        DSAPublicKey ::= INTEGER

    END
""")

_cms = compile_asn1("""
    CMS DEFINITIONS IMPLICIT TAGS ::= BEGIN

        Attribute ::= SEQUENCE {
            attrType   OBJECT IDENTIFIER,
            attrValues SET OF ANY
        }

        EncapsulatedContentInfo ::= SEQUENCE {
            eContentType OBJECT IDENTIFIER,
            eContent     [0] EXPLICIT ANY OPTIONAL
        }

        IssuerAndSerialNumber ::= SEQUENCE {
            issuer       Name,
            serialNumber INTEGER
        }

        SignerIdentifier ::= CHOICE {
            issuerAndSerialNumber IssuerAndSerialNumber,
            subjectKeyIdentifier  [0] OCTET STRING
        }

        SignerInfo ::= SEQUENCE {
            version            INTEGER,
            sid                SignerIdentifier,
            digestAlgorithm    AlgorithmIdentifier,
            signedAttrs        [0] IMPLICIT SET OF Attribute OPTIONAL,
            signatureAlgorithm AlgorithmIdentifier,
            signature          OCTET STRING,
            unsignedAttrs      [1] IMPLICIT SET OF Attribute OPTIONAL
        }

        CertificateChoices ::= CHOICE {
            certificate         Certificate,
            extendedCertificate [0] IMPLICIT ANY,
            v1AttrCert          [1] IMPLICIT ANY,
            v2AttrCert          [2] IMPLICIT ANY,
            other               [3] IMPLICIT ANY
        }

        SignedData ::= SEQUENCE {
            version          INTEGER,
            digestAlgorithms SET OF AlgorithmIdentifier,
            encapContentInfo EncapsulatedContentInfo,
            certificates     [0] IMPLICIT SET OF CertificateChoices OPTIONAL,
            crls             [1] IMPLICIT ANY OPTIONAL,
            signerInfos      SET OF SignerInfo
        }

        ContentInfo ::= SEQUENCE {
            contentType OBJECT IDENTIFIER,
            content     [0] EXPLICIT ANY OPTIONAL
        }

        SignedContentInfo ::= SEQUENCE {
            contentType OBJECT IDENTIFIER,
            content     [0] EXPLICIT SignedData OPTIONAL
        }

        EncryptedContentInfo ::= SEQUENCE {
            contentType                OBJECT IDENTIFIER,
            contentEncryptionAlgorithm AlgorithmIdentifier,
            encryptedContent           [0] IMPLICIT OCTET STRING OPTIONAL
        }

        EncryptedData ::= SEQUENCE {
            version              INTEGER,
            encryptedContentInfo EncryptedContentInfo,
            unprotectedAttrs     [1] IMPLICIT SET OF Attribute OPTIONAL
        }

    END
""", externals=_x509)

_pkcs8 = compile_asn1("""
    PKCS8 DEFINITIONS EXPLICIT TAGS ::= BEGIN

        PrivateKeyInfo ::= SEQUENCE {
            version             INTEGER,
            privateKeyAlgorithm AlgorithmIdentifier,
            privateKey          OCTET STRING
        }

        EncryptedPrivateKeyInfo ::= SEQUENCE {
            encryptionAlgorithm AlgorithmIdentifier,
            encryptedData       OCTET STRING
        }

    END
""", externals=_x509)

_ec = compile_asn1("""
    EC DEFINITIONS EXPLICIT TAGS ::= BEGIN

        ECPrivateKey ::= SEQUENCE {
            version    INTEGER,
            privateKey OCTET STRING,
            parameters [0] EXPLICIT ANY OPTIONAL,
            publicKey  [1] EXPLICIT BIT STRING OPTIONAL
        }

        ECDSASigValue ::= SEQUENCE {
            r INTEGER,
            s INTEGER
        }

    END
""")

_pkcs12 = compile_asn1("""
    PKCS12 DEFINITIONS IMPLICIT TAGS ::= BEGIN

        DigestInfo ::= SEQUENCE {
            digestAlgorithm AlgorithmIdentifier,
            digest          OCTET STRING
        }

        MacData ::= SEQUENCE {
            mac        DigestInfo,
            macSalt    OCTET STRING,
            iterations INTEGER DEFAULT 1
        }

        AuthenticatedSafeInfo ::= SEQUENCE {
            contentType OBJECT IDENTIFIER,
            content     [0] EXPLICIT ANY OPTIONAL
        }

        SafeContentsInfo ::= SEQUENCE {
            contentType OBJECT IDENTIFIER,
            content     [0] EXPLICIT ANY OPTIONAL
        }

        AuthenticatedSafe ::= SEQUENCE OF SafeContentsInfo

        SafeBag ::= SEQUENCE {
            bagId         OBJECT IDENTIFIER,
            bagValue      [0] EXPLICIT ANY,
            bagAttributes SET OF Attribute OPTIONAL
        }

        SafeContents ::= SEQUENCE OF SafeBag

        CertBag ::= SEQUENCE {
            certId    OBJECT IDENTIFIER,
            certValue [0] EXPLICIT ANY
        }

        CRLBag ::= SEQUENCE {
            crlId    OBJECT IDENTIFIER,
            crlValue [0] EXPLICIT ANY
        }

        SecretBag ::= SEQUENCE {
            secretTypeId OBJECT IDENTIFIER,
            secretValue  [0] EXPLICIT ANY
        }

        PFX ::= SEQUENCE {
            version  INTEGER,
            authSafe AuthenticatedSafeInfo,
            macData  MacData OPTIONAL
        }

    END
""", externals={**_x509, **_cms})

_tsp = compile_asn1("""
    TSP DEFINITIONS IMPLICIT TAGS ::= BEGIN

        MessageImprint ::= SEQUENCE {
            hashAlgorithm AlgorithmIdentifier,
            hashedMessage OCTET STRING
        }

        TimeStampReq ::= SEQUENCE {
            version        INTEGER,
            messageImprint MessageImprint,
            reqPolicy      OBJECT IDENTIFIER OPTIONAL,
            nonce          INTEGER OPTIONAL,
            certReq        BOOLEAN DEFAULT FALSE,
            extensions     [0] IMPLICIT Extensions OPTIONAL
        }

        PKIStatusInfo ::= SEQUENCE {
            status     INTEGER,
            statusString SEQUENCE OF UTF8String OPTIONAL,
            failInfo   BIT STRING OPTIONAL
        }

        TimeStampResp ::= SEQUENCE {
            status         PKIStatusInfo,
            timeStampToken ContentInfo OPTIONAL
        }

        Accuracy ::= SEQUENCE {
            seconds INTEGER OPTIONAL,
            millis  [0] INTEGER OPTIONAL,
            micros  [1] INTEGER OPTIONAL
        }

        TSTInfo ::= SEQUENCE {
            version        INTEGER,
            policy         OBJECT IDENTIFIER,
            messageImprint MessageImprint,
            serialNumber   INTEGER,
            genTime        GeneralizedTime,
            accuracy       Accuracy OPTIONAL,
            ordering       BOOLEAN DEFAULT FALSE,
            nonce          INTEGER OPTIONAL,
            tsa            [0] EXPLICIT ANY OPTIONAL,
            extensions     [1] IMPLICIT Extensions OPTIONAL
        }

    END
""", externals={**_x509, **_cms})

_spc = compile_asn1("""
    SPC DEFINITIONS IMPLICIT TAGS ::= BEGIN
        SpcString ::= CHOICE {
            unicode [0] IMPLICIT BMPString,
            ascii   [1] IMPLICIT IA5String
        }
        SpcSerializedObject ::= SEQUENCE {
            classId        OCTET STRING,
            serializedData OCTET STRING
        }
        SpcLink ::= CHOICE {
            url      [0] IMPLICIT IA5String,
            moniker  [1] IMPLICIT SpcSerializedObject,
            file     [2] EXPLICIT SpcString
        }
        SpcSpOpusInfo ::= SEQUENCE {
            programName [0] EXPLICIT SpcString OPTIONAL,
            moreInfo    [1] EXPLICIT SpcLink OPTIONAL
        }
        SpcAttributeTypeAndOptionalValue ::= SEQUENCE {
            type  OBJECT IDENTIFIER,
            value ANY OPTIONAL
        }
        SpcIndirectDataContent ::= SEQUENCE {
            data          SpcAttributeTypeAndOptionalValue,
            messageDigest DigestInfo
        }
        SpcPeImageData ::= SEQUENCE {
            flags BIT STRING OPTIONAL,
            file  [0] EXPLICIT SpcLink OPTIONAL
        }
    END
""", externals={**_x509, **_pkcs12})

_ocsp = compile_asn1("""
    OCSP DEFINITIONS EXPLICIT TAGS ::= BEGIN

        CertID ::= SEQUENCE {
            hashAlgorithm  AlgorithmIdentifier,
            issuerNameHash OCTET STRING,
            issuerKeyHash  OCTET STRING,
            serialNumber   INTEGER
        }

        Request ::= SEQUENCE {
            reqCert                 CertID,
            singleRequestExtensions [0] EXPLICIT Extensions OPTIONAL
        }

        TBSRequest ::= SEQUENCE {
            version            [0] EXPLICIT INTEGER DEFAULT 0,
            requestorName      [1] EXPLICIT ANY OPTIONAL,
            requestList        SEQUENCE OF Request,
            requestExtensions  [2] EXPLICIT Extensions OPTIONAL
        }

        Signature ::= SEQUENCE {
            signatureAlgorithm AlgorithmIdentifier,
            signature          BIT STRING,
            certs              [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL
        }

        OCSPRequest ::= SEQUENCE {
            tbsRequest         TBSRequest,
            optionalSignature  [0] EXPLICIT Signature OPTIONAL
        }

        ResponseBytes ::= SEQUENCE {
            responseType OBJECT IDENTIFIER,
            response     OCTET STRING
        }

        OCSPResponse ::= SEQUENCE {
            responseStatus ENUMERATED,
            responseBytes  [0] EXPLICIT ResponseBytes OPTIONAL
        }

        ResponderID ::= CHOICE {
            byName [1] Name,
            byKey  [2] OCTET STRING
        }

        RevokedInfo ::= SEQUENCE {
            revocationTime   GeneralizedTime,
            revocationReason [0] EXPLICIT ENUMERATED OPTIONAL
        }

        CertStatus ::= CHOICE {
            good    [0] IMPLICIT NULL,
            revoked [1] IMPLICIT RevokedInfo,
            unknown [2] IMPLICIT NULL
        }

        SingleResponse ::= SEQUENCE {
            certID           CertID,
            certStatus       CertStatus,
            thisUpdate       GeneralizedTime,
            nextUpdate       [0] EXPLICIT GeneralizedTime OPTIONAL,
            singleExtensions [1] EXPLICIT Extensions OPTIONAL
        }

        ResponseData ::= SEQUENCE {
            version            [0] EXPLICIT INTEGER DEFAULT 0,
            responderID        ResponderID,
            producedAt         GeneralizedTime,
            responses          SEQUENCE OF SingleResponse,
            responseExtensions [1] EXPLICIT Extensions OPTIONAL
        }

        BasicOCSPResponse ::= SEQUENCE {
            tbsResponseData    ResponseData,
            signatureAlgorithm AlgorithmIdentifier,
            signature          BIT STRING,
            certs              [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL
        }

    END
""", externals=_x509)

_ldap = compile_asn1("""
    LDAP DEFINITIONS IMPLICIT TAGS ::= BEGIN

        Control ::= SEQUENCE {
            controlType  OCTET STRING,
            criticality  BOOLEAN DEFAULT FALSE,
            controlValue OCTET STRING OPTIONAL
        }

        Controls ::= SEQUENCE OF Control

        LDAPResult ::= SEQUENCE {
            resultCode        ENUMERATED,
            matchedDN         OCTET STRING,
            diagnosticMessage OCTET STRING,
            referral          [3] SEQUENCE OF OCTET STRING OPTIONAL
        }

        LDAPMessage ::= SEQUENCE {
            messageID  INTEGER,
            protocolOp CHOICE {
                bindRequest    [APPLICATION 0] SEQUENCE {
                    version        INTEGER,
                    name           OCTET STRING,
                    authentication CHOICE {
                        simple [0] OCTET STRING,
                        sasl   [3] SEQUENCE {
                            mechanism   OCTET STRING,
                            credentials OCTET STRING OPTIONAL
                        }
                    }
                },
                bindResponse   [APPLICATION 1] SEQUENCE {
                    resultCode        ENUMERATED,
                    matchedDN         OCTET STRING,
                    diagnosticMessage OCTET STRING,
                    referral          [3] SEQUENCE OF OCTET STRING OPTIONAL,
                    serverSaslCreds   [7] OCTET STRING OPTIONAL
                },
                unbindRequest    [APPLICATION 2] NULL,
                searchRequest    [APPLICATION 3] SEQUENCE {
                    baseObject   OCTET STRING,
                    scope        ENUMERATED,
                    derefAliases ENUMERATED,
                    sizeLimit    INTEGER,
                    timeLimit    INTEGER,
                    typesOnly    BOOLEAN,
                    filter       ANY,
                    attributes   SEQUENCE OF OCTET STRING
                },
                searchResEntry   [APPLICATION 4] SEQUENCE {
                    objectName OCTET STRING,
                    attributes SEQUENCE OF SEQUENCE {
                        type OCTET STRING,
                        vals SET OF OCTET STRING
                    }
                },
                searchResDone    [APPLICATION 5] LDAPResult,
                modifyRequest    [APPLICATION 6] SEQUENCE {
                    object  OCTET STRING,
                    changes SEQUENCE OF SEQUENCE {
                        operation    ENUMERATED,
                        modification SEQUENCE {
                            type OCTET STRING,
                            vals SET OF OCTET STRING
                        }
                    }
                },
                modifyResponse   [APPLICATION 7] LDAPResult,
                addRequest       [APPLICATION 8] SEQUENCE {
                    entry      OCTET STRING,
                    attributes SEQUENCE OF SEQUENCE {
                        type OCTET STRING,
                        vals SET OF OCTET STRING
                    }
                },
                addResponse      [APPLICATION 9] LDAPResult,
                delRequest       [APPLICATION 10] OCTET STRING,
                delResponse      [APPLICATION 11] LDAPResult,
                modDNRequest     [APPLICATION 12] SEQUENCE {
                    entry        OCTET STRING,
                    newrdn       OCTET STRING,
                    deleteoldrdn BOOLEAN,
                    newSuperior  [0] OCTET STRING OPTIONAL
                },
                modDNResponse    [APPLICATION 13] LDAPResult,
                compareRequest   [APPLICATION 14] SEQUENCE {
                    entry OCTET STRING,
                    ava   SEQUENCE {
                        attributeDesc  OCTET STRING,
                        assertionValue OCTET STRING
                    }
                },
                compareResponse  [APPLICATION 15] LDAPResult,
                abandonRequest   [APPLICATION 16] INTEGER,
                searchReference  [APPLICATION 19] SEQUENCE OF OCTET STRING,
                extendedReq      [APPLICATION 23] SEQUENCE {
                    requestName  [0] OCTET STRING,
                    requestValue [1] OCTET STRING OPTIONAL
                },
                extendedResp     [APPLICATION 24] SEQUENCE {
                    resultCode        ENUMERATED,
                    matchedDN         OCTET STRING,
                    diagnosticMessage OCTET STRING,
                    referral          [3] SEQUENCE OF OCTET STRING OPTIONAL,
                    responseName      [10] OCTET STRING OPTIONAL,
                    responseValue     [11] OCTET STRING OPTIONAL
                },
                intermediateResponse [APPLICATION 25] SEQUENCE {
                    responseName  [0] OCTET STRING OPTIONAL,
                    responseValue [1] OCTET STRING OPTIONAL
                }
            },
            controls [0] Controls OPTIONAL
        }

    END
""")

SpcSpOpusInfo = _spc['SpcSpOpusInfo']

Certificate = _x509['Certificate']
CertificateList = _x509['CertificateList']
CertificationRequest = _x509['CertificationRequest']
RSAPrivateKey = _rsa['RSAPrivateKey']
RSAPublicKey = _rsa['RSAPublicKey']
ContentInfo = _cms['ContentInfo']
SignedContentInfo = _cms['SignedContentInfo']
PrivateKeyInfo = _pkcs8['PrivateKeyInfo']
EncryptedPrivateKeyInfo = _pkcs8['EncryptedPrivateKeyInfo']
ECPrivateKey = _ec['ECPrivateKey']
PFX = _pkcs12['PFX']
TimeStampReq = _tsp['TimeStampReq']
TimeStampResp = _tsp['TimeStampResp']
OCSPRequest = _ocsp['OCSPRequest']
OCSPResponse = _ocsp['OCSPResponse']
LDAPMessage = _ldap['LDAPMessage']


def _annotate(schema, **transforms: str):
    for field in schema.fields:
        if field.name in transforms:
            field.transform = transforms[field.name]


_annotate(_x509['TBSCertificate'], issuer='name', subject='name')
_annotate(_cms['IssuerAndSerialNumber'], issuer='name')
_annotate(_cms['SignerInfo'], signedAttrs='attributes', unsignedAttrs='attributes')

TSTInfo = _tsp['TSTInfo']
SignedData = _cms['SignedData']
SignerInfo = _cms['SignerInfo']
SpcIndirectDataContent = _spc['SpcIndirectDataContent']
SpcPeImageData = _spc['SpcPeImageData']

PAGE_HASHES_CLASS_ID = bytes.fromhex('a6b586d5b4a12466ae05a217da8e60d6')
"""
The class id of the `SpcSerializedObject` that holds the page hashes of an Authenticode signature.
"""

ATTRIBUTE_TYPES: dict[str | bytes, SchemaType] = {
    '1.2.840.113549.1.9.3'       : OID,
    '1.2.840.113549.1.9.4'       : OCTET_STRING,
    '1.2.840.113549.1.9.5'       : _x509['Time'],
    '1.2.840.113549.1.9.6'       : SignerInfo,
    '1.2.840.113549.1.9.16.2.14' : ContentInfo,
    '1.3.6.1.4.1.311.2.1.11'     : SeqOf(OID),
    '1.3.6.1.4.1.311.2.1.12'     : SpcSpOpusInfo,
    '1.3.6.1.4.1.311.2.4.1'      : ContentInfo,
    '1.3.6.1.4.1.311.3.3.1'      : ContentInfo,
}
"""
The types of the values of CMS attributes, by the attribute type.
"""

ECDSA_SIGNATURES: dict[str | bytes, SchemaType] = {
    '1.2.840.10045.4.1'   : _ec['ECDSASigValue'],
    '1.2.840.10045.4.3.1' : _ec['ECDSASigValue'],
    '1.2.840.10045.4.3.2' : _ec['ECDSASigValue'],
    '1.2.840.10045.4.3.3' : _ec['ECDSASigValue'],
    '1.2.840.10045.4.3.4' : _ec['ECDSASigValue'],
}
"""
The type of a signature value, by the signature algorithm: the ECDSA algorithms.
"""

PRIVATE_KEYS: dict[str | bytes, SchemaType] = {
    '1.2.840.113549.1.1.1' : RSAPrivateKey,
    '1.2.840.10045.2.1'    : ECPrivateKey,
}
"""
The type of the private key that a PKCS#8 PrivateKeyInfo holds, by its algorithm.
"""

BAG_TYPES: dict[str | bytes, SchemaType] = {
    '1.2.840.113549.1.12.10.1.1' : PrivateKeyInfo,
    '1.2.840.113549.1.12.10.1.2' : EncryptedPrivateKeyInfo,
    '1.2.840.113549.1.12.10.1.3' : _pkcs12['CertBag'],
    '1.2.840.113549.1.12.10.1.4' : _pkcs12['CRLBag'],
    '1.2.840.113549.1.12.10.1.5' : _pkcs12['SecretBag'],
    '1.2.840.113549.1.12.10.1.6' : _pkcs12['SafeContents'],
}
"""
The type of the value of a PKCS#12 SafeBag, by its bag type.
"""

ALGORITHM_PARAMETERS: dict[str | bytes, SchemaType] = {
    '1.2.840.113549.1.1.8'  : _x509['AlgorithmIdentifier'],
    '1.2.840.113549.1.1.10' : _rsa['RSASSA-PSS-params'],
    '1.2.840.10040.4.1'     : _dsa['Dss-Parms'],
}
"""
The type of the parameters of an algorithm, by the algorithm: the digest of MGF1, the parameters of
RSASSA-PSS, and the domain of DSA.
"""

PUBLIC_KEYS: dict[str | bytes, SchemaType] = {
    '1.2.840.113549.1.1.1'  : ANY,
    '1.2.840.113549.1.1.10' : ANY,
    '1.2.840.10040.4.1'     : _dsa['DSAPublicKey'],
}
"""
The type of the public key that a SubjectPublicKeyInfo holds, by its algorithm: RSA keys for PKCS#1
v1.5 and for RSASSA-PSS, shown as their two numbers, and DSA keys.
"""

declare(_x509['Extension'], 'extnValue', ANY)
declare(_x509['AlgorithmIdentifier'], 'parameters', ALGORITHM_PARAMETERS, 'algorithm')
declare(_x509['SubjectPublicKeyInfo'], 'subjectPublicKey', PUBLIC_KEYS, 'algorithm.algorithm')
declare(PrivateKeyInfo, 'privateKey', PRIVATE_KEYS, 'privateKeyAlgorithm.algorithm')
declare(_x509['Certificate'], 'signatureValue', ECDSA_SIGNATURES, 'signatureAlgorithm.algorithm')
declare(_x509['CertificateList'], 'signatureValue', ECDSA_SIGNATURES, 'signatureAlgorithm.algorithm')
declare(_x509['CertificationRequest'], 'signature', ECDSA_SIGNATURES, 'signatureAlgorithm.algorithm')
declare(SignerInfo, 'signature', ECDSA_SIGNATURES, 'signatureAlgorithm.algorithm')
declare(_cms['Attribute'], 'attrValues', ATTRIBUTE_TYPES, 'attrType')
declare(ContentInfo, 'content', {'1.2.840.113549.1.7.2': SignedData}, 'contentType')
declare(_cms['EncapsulatedContentInfo'], 'eContent', {
    '1.3.6.1.4.1.311.2.1.4'     : SpcIndirectDataContent,
    '1.2.840.113549.1.9.16.1.4' : Contains(TSTInfo),
}, 'eContentType')
declare(_pkcs12['AuthenticatedSafeInfo'], 'content', {
    '1.2.840.113549.1.7.1' : Contains(_pkcs12['AuthenticatedSafe']),
    '1.2.840.113549.1.7.2' : SignedData,
}, 'contentType')
declare(_pkcs12['SafeContentsInfo'], 'content', {
    '1.2.840.113549.1.7.1' : Contains(_pkcs12['SafeContents']),
    '1.2.840.113549.1.7.6' : _cms['EncryptedData'],
}, 'contentType')
declare(_pkcs12['SafeBag'], 'bagValue', BAG_TYPES, 'bagId')
declare(_pkcs12['CertBag'], 'certValue', {'1.2.840.113549.1.9.22.1': Contains(Certificate)}, 'certId')
declare(_pkcs12['CRLBag'], 'crlValue', {'1.2.840.113549.1.9.23.1': Contains(CertificateList)}, 'crlId')
declare(_ocsp['ResponseBytes'], 'response', {'1.3.6.1.5.5.7.48.1.1': _ocsp['BasicOCSPResponse']}, 'responseType')
declare(_ocsp['BasicOCSPResponse'], 'signature', ECDSA_SIGNATURES, 'signatureAlgorithm.algorithm')
declare(_ocsp['Signature'], 'signature', ECDSA_SIGNATURES, 'signatureAlgorithm.algorithm')
declare(_spc['SpcAttributeTypeAndOptionalValue'], 'value', {'1.3.6.1.4.1.311.2.1.15': SpcPeImageData}, 'type')
declare(_spc['SpcSerializedObject'], 'serializedData', {PAGE_HASHES_CLASS_ID: ANY}, 'classId')

ROOT_SCHEMAS = [
    ('SignedContentInfo', SignedContentInfo, 0),
    ('ContentInfo', ContentInfo, 0),
    ('Certificate', Certificate, 0),
    ('CertificateList', CertificateList, 0),
    ('CertificationRequest', CertificationRequest, 0),
    ('PFX', PFX, 64),
    ('RSAPrivateKey', RSAPrivateKey, 64),
    ('PrivateKeyInfo', PrivateKeyInfo, 16),
    ('EncryptedPrivateKeyInfo', EncryptedPrivateKeyInfo, 16),
    ('ECPrivateKey', ECPrivateKey, 16),
    ('RSAPublicKey', RSAPublicKey, 32),
    ('TimeStampResp', TimeStampResp, 0),
    ('TimeStampReq', TimeStampReq, 16),
    ('OCSPResponse', OCSPResponse, 0),
    ('OCSPRequest', OCSPRequest, 16),
    ('LDAPMessage', LDAPMessage, 0),
]
