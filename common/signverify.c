#include "dhcpd.h"

RSA *gen_rsa_keys(long size)
{
	RSA *rsa;
	rsa = RSA_new();
	rsa = RSA_generate_key(size,65537,NULL,NULL);
	return rsa;
}

int sign_bytes(char *bytes, unsigned char *dest, int numbytes, RSA *shared_key)
{
	int ret,s1,s2,size;
	int slen = -1;
	int slenk = -1;
	unsigned char *temp;
	unsigned char *key;
	unsigned char *kdig;
	char *p;
	RSA *rsa = gen_rsa_keys(LOCAL_KEY_BITS);

	temp = (unsigned char *)malloc(RSA_size(rsa));
	kdig = OPENSSL_malloc(SHA_DIGEST_LENGTH);
	kdig = SHA1(key,numbytes,kdig);
	ret = RSA_sign(NID_sha1,kdig,SHA_DIGEST_LENGTH,temp,&slen,rsa);
	free(kdig);
	if(ret == 0)
		return -1;
	size = i2d_RSAPublicKey(rsa,NULL);
	if(size >= 0)
	{
		unsigned char *tkey;
		key = OPENSSL_malloc(size);
		tkey = key;
		size = i2d_RSAPublicKey(rsa,&tkey);
		
		s1 = RSA_size(rsa);
		memcpy(dest,&s1,sizeof(int));
		memcpy(dest+sizeof(int),&size,sizeof(int));
		s2 = RSA_size(shared_key);
		memcpy(dest+2*sizeof(int),&s2,sizeof(int));
		memcpy(dest+3*sizeof(int),temp,RSA_size(rsa));
		memcpy(dest+3*sizeof(int)+RSA_size(rsa),key,size);

		p = dest+sizeof(int);
		free(temp);
		temp = (unsigned char *)malloc(RSA_size(shared_key));
		kdig = OPENSSL_malloc(SHA_DIGEST_LENGTH);
		kdig = SHA1(key,size,kdig);
		ret = RSA_sign(NID_sha1,kdig,SHA_DIGEST_LENGTH,temp,&slenk,shared_key);
		if(ret == 0)
			return -1;
		memcpy(dest+3*sizeof(int)+RSA_size(rsa)+size,temp,RSA_size(shared_key));
		return 3*sizeof(int)+RSA_size(rsa)+size+RSA_size(shared_key);
	}
	else
		return -1;
}

int verify_bytes(char *pbytes, int nbytes, char *val, RSA *shared_key)
{
	unsigned char *bytes,*sigm,*key,*sigk,*kdig;
	int lsm,lk,lsk;
	int ret;
	RSA *rsa;
	
	bytes = (unsigned char *)malloc(nbytes);
	memcpy(bytes,pbytes,nbytes);
	memcpy(&lsm,val,sizeof(int));
	memcpy(&lk,val+sizeof(int),sizeof(int));
	memcpy(&lsk,val+2*sizeof(int),sizeof(int));

	sigm = (unsigned char *)malloc(lsm);
	key = (unsigned char *)malloc(lk);
	sigk = (unsigned char *)malloc(lsk);

	memcpy(sigm,val+3*sizeof(int),lsm);
	memcpy(key,val+3*sizeof(int)+lsm,lk);
	memcpy(sigk,val+3*sizeof(int)+lsm+lk,lsk);

	kdig = OPENSSL_malloc(SHA_DIGEST_LENGTH);
	kdig = SHA1(key,lk,kdig);
	ret = RSA_verify(NID_sha1,kdig,SHA_DIGEST_LENGTH,sigk,lsk,shared_key);
	if(ret != 1)
		return 0;
	free(kdig);
	kdig = OPENSSL_malloc(SHA_DIGEST_LENGTH);
	kdig = SHA1(pbytes,nbytes,kdig);
	rsa = d2i_RSAPublicKey(NULL,&key,lk);
	ret = RSA_verify(NID_sha1,kdig,SHA_DIGEST_LENGTH,sigm,lsm,rsa);
	return ret;
}
