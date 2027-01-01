# UserAttr
set all_graphs {
  tac_plus/UserAttr
  {or
    {line
      {optx
        'password
      }
      {or
        {line
          {or
            'login 'pap
          }
          '= PasswordExprHash
        }
        {line
          {or
            'chap 'ms-chap
          }
          '= PasswordExpr
        }
      }
    }
    {line
      'password
      {optx
        'acl
        {optx
          'not
        }
        aclName
      }
      '= PasswdExpr
    }
    {line
      'password
      {optx
        'acl
        {optx
          'not
        }
        aclName
      }
      '{
      {or
        {line
          {or
            'login 'pap
          }
          '= PasswordExprHash
        }
        {line
          {or
            'chap 'ms-chap
          }
          '= PasswordExpr
        }
      }
      '}
    }
  }
}
