#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/ssl.h>
#include <openssl/opensslv.h>
#include <json-c/json.h>
static int decode(const char *hex, unsigned char *out, size_t n) {
 if(strlen(hex)!=2*n)return 0;
 for (size_t i=0;i<n;i++){unsigned x;if(sscanf(hex+2*i,"%2x",&x)!=1)return 0;out[i]=(unsigned char)x;} return 1;
}
int main(void) {
 unsigned char pub[32],sig[64];
 if(!decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",pub,32)||!decode("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",sig,64))return 2;
 OSSL_LIB_CTX *lib=OSSL_LIB_CTX_new(); if(!lib)return 2;
 OSSL_PROVIDER *provider=OSSL_PROVIDER_load(lib,"default");if(!provider)return 2;
 EVP_PKEY *key=EVP_PKEY_new_raw_public_key_ex(lib,"ED25519","provider=default",pub,sizeof(pub));
 EVP_MD_CTX *ctx=EVP_MD_CTX_new();if(!key||!ctx)return 2;
 if(EVP_DigestVerifyInit_ex(ctx,NULL,NULL,lib,"provider=default",key,NULL)!=1)return 2;
 int good=EVP_DigestVerify(ctx,sig,sizeof(sig),(const unsigned char *)"",0);
 sig[0]^=1;EVP_MD_CTX_reset(ctx);
 if(EVP_DigestVerifyInit_ex(ctx,NULL,NULL,lib,"provider=default",key,NULL)!=1)return 2;
 int bad=EVP_DigestVerify(ctx,sig,sizeof(sig),(const unsigned char *)"",0);
 printf("openssl_headers=%s\nopenssl_library=%s\nprovider=%s\ned25519_known_answer=%d\ned25519_mutated_signature=%d\n",OPENSSL_VERSION_TEXT,OpenSSL_version(OPENSSL_VERSION),OSSL_PROVIDER_get0_name(provider),good,bad);
 printf("json_c=%s\n",json_c_version());
 struct json_tokener *tok=json_tokener_new_ex(4);if(!tok)return 2;
 json_tokener_set_flags(tok,JSON_TOKENER_STRICT|JSON_TOKENER_VALIDATE_UTF8);
 const char *input="{\"a\":1,\"\\u0061\":2}";
 struct json_object *o=json_tokener_parse_ex(tok,input,(int)strlen(input));
 struct json_object *value=NULL;
 int duplicate_accepted=o&&json_tokener_get_error(tok)==json_tokener_success&&json_object_object_get_ex(o,"a",&value)&&json_object_get_int(value)==2;
 printf("strict_json_parser_collapses_decoded_duplicate=%d\n",duplicate_accepted);
 if(o)json_object_put(o);
 json_tokener_free(tok);
 EVP_MD_CTX_free(ctx);EVP_PKEY_free(key);OSSL_PROVIDER_unload(provider);OSSL_LIB_CTX_free(lib);
 return good==1&&bad!=1&&duplicate_accepted?0:1;
}
