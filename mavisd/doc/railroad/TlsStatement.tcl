# TlsStatement
set all_graphs {
  mavisd/TlsStatement
  {line
    'tls
    {or
      {line
        'psk
        {or
          {line 'id '= string }
          {line 'key '= {optx 'hex } hexString }
          {line 'keyfile '= keyFile }
        }
      }
      {line 'cert-file '= certFile }
      {line 'key-file '= keyFile }
      {line 'cert-chain '= certFile }
      {line 'ca-file '= certFile }
      {line 'passphrase '= string }
      {line 'crl-dir '= directory }
      {line 'peer 'name '= string }
      {line
        'version '=
        {loop
          {or 'DTLSv1.2 'DTLSv1.3 }
          ',
        }
      }
    }
  }
}
