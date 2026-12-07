UPDATE auth_user
SET email_verified = true
WHERE id = '00000000-0000-0000-0000-0000000000a1'
  AND email = 'admin@example.com'
  AND NOT email_verified;
