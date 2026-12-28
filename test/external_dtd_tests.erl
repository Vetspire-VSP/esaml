%% A DOCTYPE external identifier must never make the parser open a resource,
%% while ordinary signed and encrypted responses keep validating.
-module(external_dtd_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("public_key/include/public_key.hrl").
-include("esaml.hrl").

-define(DEFLATE, <<"urn:oasis:names:tc:SAML:2.0:bindings:URL-Encoding:DEFLATE">>).
-define(CONSUME_URI, "https://sp.example.com/consume").
-define(ENTITY_ID, "https://sp.example.com/metadata").
-define(REFUSED, {error, external_resources_not_allowed}).

external_dtd_test_() ->
    {setup, fun make_paths/0, fun remove_paths/1, fun(Paths) ->
        [refusal_cases(Paths),
         blocking_cases(Paths),
         encrypted_assertion_with_external_dtd(Paths)]
    end}.

refusal_cases(#{dtd := Dtd, missing := Missing, dir := Dir}) ->
    Targets = [{"existing DTD", Dtd}, {"missing file", Missing}, {"directory", Dir}],
    Identifiers = [
        {"bare SYSTEM path", fun(P) -> "SYSTEM \"" ++ P ++ "\"" end},
        {"file:// SYSTEM", fun(P) -> "SYSTEM \"file://" ++ P ++ "\"" end},
        {"PUBLIC", fun(P) -> "PUBLIC \"-//Example//DTD SAML//EN\" \"" ++ P ++ "\"" end}
    ],
    [{Name ++ " to " ++ Target, ?_assertEqual(?REFUSED, refusal(post, response_with_doctype(Id(Path))))}
     || {Target, Path} <- Targets, {Name, Id} <- Identifiers]
    ++
    [{"http:// SYSTEM",
      ?_assertEqual(?REFUSED, refusal(post, response_with_doctype("SYSTEM \"http://127.0.0.1:1/saml.dtd\"")))},
     {"DEFLATE binding",
      ?_assertEqual(?REFUSED, refusal(deflate, response_with_doctype("SYSTEM \"" ++ Dtd ++ "\"")))},
     {"parse_xml/1 as used for metadata",
      ?_assertExit({fatal, {{error_fetching_DTD, {_, ?REFUSED}}, _, _, _}},
                   esaml_util:parse_xml(response_with_doctype("SYSTEM \"" ++ Dtd ++ "\"")))}].

blocking_cases(#{fifo := Fifo}) ->
    {"FIFO with no writer", {timeout, 5,
     ?_assertEqual(?REFUSED, refusal(post, response_with_doctype("SYSTEM \"" ++ Fifo ++ "\"")))}}.

encrypted_assertion_with_external_dtd(#{fifo := Fifo}) ->
    {"decrypted assertion naming a FIFO", {timeout, 5, fun() ->
        #{key := Key} = Idp = idp(),
        Assertion = "<!DOCTYPE saml:Assertion SYSTEM \"" ++ Fifo ++ "\">" ++ assertion_xml(),
        Doc = esaml_binding:decode_response(<<>>, base64:encode(encrypted_response(Assertion, Idp))),
        ?assertEqual({error, bad_assertion},
                     esaml_sp:validate_assertion(Doc, (sp(Idp))#esaml_sp{key = Key}))
    end}}.

signed_response_still_validates_test_() ->
    Idp = idp(),
    Signed = signed_response(Idp),
    SP = (sp(Idp))#esaml_sp{idp_signs_envelopes = true},
    [{"POST", ?_assertMatch({ok, #esaml_assertion{}},
        esaml_sp:validate_assertion(esaml_binding:decode_response(<<>>, base64:encode(Signed)), SP))},
     {"DEFLATE", ?_assertMatch({ok, #esaml_assertion{}},
        esaml_sp:validate_assertion(esaml_binding:decode_response(?DEFLATE, base64:encode(zlib:zip(Signed))), SP))}].

encrypted_assertion_still_validates_test() ->
    #{key := Key} = Idp = idp(),
    Doc = esaml_binding:decode_response(<<>>, base64:encode(encrypted_response(assertion_xml(), Idp))),
    ?assertMatch({ok, #esaml_assertion{recipient = ?CONSUME_URI}},
                 esaml_sp:validate_assertion(Doc, (sp(Idp))#esaml_sp{key = Key, encrypt_mandatory = true})).

refusal(Binding, Xml) ->
    Payload = case Binding of
        post -> {<<>>, base64:encode(Xml)};
        deflate -> {?DEFLATE, base64:encode(zlib:zip(Xml))}
    end,
    try esaml_binding:decode_response(element(1, Payload), element(2, Payload)) of
        Doc -> {parsed, Doc}
    catch
        exit:{fatal, {{error_fetching_DTD, {_Spec, Reason}}, _File, _Line, _Col}} -> Reason
    end.

make_paths() ->
    Dir = filename:join(filename:basedir(user_cache, "esaml_external_dtd_tests"), integer_to_list(erlang:unique_integer([positive]))),
    Dtd = filename:join(Dir, "saml.dtd"),
    Fifo = filename:join(Dir, "blocking.fifo"),
    ok = filelib:ensure_dir(Dtd),
    ok = file:write_file(Dtd, "<!ATTLIST samlp:Response Injected CDATA \"from-dtd\">"),
    "" = os:cmd("mkfifo " ++ Fifo),
    #{dir => Dir, dtd => Dtd, fifo => Fifo, missing => filename:join(Dir, "missing.dtd")}.

remove_paths(#{dir := Dir}) ->
    file:del_dir_r(Dir).

response_with_doctype(ExternalId) ->
    "<?xml version=\"1.0\"?>"
    "<!DOCTYPE samlp:Response " ++ ExternalId ++ ">"
    "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" Version=\"2.0\"/>".

idp() ->
    public_key:pkix_test_root_cert("esaml test idp", [{key, {rsa, 2048, 65537}}]).

sp(#{cert := Cert}) ->
    #esaml_sp{consume_uri = ?CONSUME_URI,
              entity_id = ?ENTITY_ID,
              idp_signs_envelopes = false,
              idp_signs_assertions = false,
              trusted_fingerprints = [{sha256, crypto:hash(sha256, Cert)}]}.

saml_time(OffsetSecs) ->
    Now = calendar:datetime_to_gregorian_seconds(calendar:universal_time()),
    esaml_util:datetime_to_saml(calendar:gregorian_seconds_to_datetime(Now + OffsetSecs)).

assertion_xml() ->
    "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_a1\" Version=\"2.0\" IssueInstant=\"" ++ saml_time(0) ++ "\">"
    "<saml:Issuer>https://idp.example.com</saml:Issuer>"
    "<saml:Subject><saml:NameID>user</saml:NameID>"
    "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">"
    "<saml:SubjectConfirmationData Recipient=\"" ?CONSUME_URI "\" NotOnOrAfter=\"" ++ saml_time(300) ++ "\"/>"
    "</saml:SubjectConfirmation></saml:Subject>"
    "<saml:Conditions NotBefore=\"" ++ saml_time(-60) ++ "\" NotOnOrAfter=\"" ++ saml_time(300) ++ "\">"
    "<saml:AudienceRestriction><saml:Audience>" ?ENTITY_ID "</saml:Audience></saml:AudienceRestriction>"
    "</saml:Conditions></saml:Assertion>".

response_xml(Body) ->
    "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" "
    "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_r1\" Version=\"2.0\" IssueInstant=\"" ++ saml_time(0) ++ "\">"
    "<saml:Issuer>https://idp.example.com</saml:Issuer>"
    "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>"
    ++ Body ++
    "</samlp:Response>".

signed_response(#{key := Key, cert := Cert}) ->
    Signed = xmerl_dsig:sign(esaml_util:parse_xml(response_xml(assertion_xml())), Key, Cert),
    unicode:characters_to_binary(xmerl:export_simple([Signed], xmerl_xml)).

encrypted_response(AssertionXml, #{key := #'RSAPrivateKey'{modulus = N, publicExponent = E}}) ->
    AesKey = crypto:strong_rand_bytes(16),
    IV = crypto:strong_rand_bytes(16),
    Plain = list_to_binary(AssertionXml),
    PadLen = 16 - (byte_size(Plain) rem 16),
    Cipher = crypto:crypto_one_time(aes_128_cbc, AesKey, IV, <<Plain/binary, (binary:copy(<<PadLen>>, PadLen))/binary>>, true),
    WrappedKey = public_key:encrypt_public(AesKey, #'RSAPublicKey'{modulus = N, publicExponent = E},
                                           [{rsa_padding, rsa_pkcs1_oaep_padding}]),
    list_to_binary(response_xml(
        "<saml:EncryptedAssertion>"
        "<xenc:EncryptedData xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\" Type=\"http://www.w3.org/2001/04/xmlenc#Element\">"
        "<xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>"
        "<ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><xenc:EncryptedKey>"
        "<xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\"/>"
        "<xenc:CipherData><xenc:CipherValue>" ++ binary_to_list(base64:encode(WrappedKey)) ++ "</xenc:CipherValue></xenc:CipherData>"
        "</xenc:EncryptedKey></ds:KeyInfo>"
        "<xenc:CipherData><xenc:CipherValue>" ++ binary_to_list(base64:encode(<<IV/binary, Cipher/binary>>)) ++ "</xenc:CipherValue></xenc:CipherData>"
        "</xenc:EncryptedData></saml:EncryptedAssertion>")).
