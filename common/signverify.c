#include "dhcpd.h"

RSA *gen_rsa_keys(long size)
{
	RSA *rsa;
	rsa = RSA_new();
	rsa = RSA_generate_key(size,KEY_EXP,NULL,NULL);
	return rsa;
}

int sign_bytes_certify(char *bytes, unsigned char *dest, int numbytes, RSA *local_key, RSA *shared_key)
{
	int ret,s1,s2,size;
	int slen = -1;
	int slenk = -1;
	u_int8_t flag = 1;
	unsigned char *temp;
	unsigned char *key;
	unsigned char *kdig;

	temp = (unsigned char *)malloc(RSA_size(local_key));
	kdig = OPENSSL_malloc(SHA_DIGEST_LENGTH);
	kdig = SHA1(bytes,numbytes,kdig);
	ret = RSA_sign(NID_sha1,kdig,SHA_DIGEST_LENGTH,temp,&slen,local_key);
	free(kdig);
	if(ret == 0)
		return -1;
	size = i2d_RSAPublicKey(local_key,NULL);
	if(size >= 0)
	{
		unsigned char *tkey;
		key = OPENSSL_malloc(size);
		tkey = key;
		size = i2d_RSAPublicKey(local_key,&tkey);
		
		s1 = RSA_size(local_key);
		memcpy(dest,&flag,1);
		memcpy(dest+1,&s1,sizeof(int));
		memcpy(dest+1+sizeof(int),&size,sizeof(int));
		s2 = RSA_size(shared_key);
		memcpy(dest+1+2*sizeof(int),&s2,sizeof(int));
		memcpy(dest+1+3*sizeof(int),temp,RSA_size(local_key));
		memcpy(dest+1+3*sizeof(int)+RSA_size(local_key),key,size);

		free(temp);
		temp = (unsigned char *)malloc(RSA_size(shared_key));
		kdig = OPENSSL_malloc(SHA_DIGEST_LENGTH);
		kdig = SHA1(key,size,kdig);
		ret = RSA_sign(NID_sha1,kdig,SHA_DIGEST_LENGTH,temp,&slenk,shared_key);
		if(ret == 0)
			return -1;
		memcpy(dest+1+3*sizeof(int)+RSA_size(local_key)+size,temp,RSA_size(shared_key));
		return 1+3*sizeof(int)+RSA_size(local_key)+size+RSA_size(shared_key);
	}
	else
		return -1;
}

int verify_bytes_certify(char *pbytes, int nbytes, char *val, RSA *shared_key)
{
	unsigned char *bytes,*sigm,*key,*sigk,*kdig;
	int lsm,lk,lsk;
	int ret;
	
	bytes = (unsigned char *)malloc(nbytes);
	memcpy(bytes,pbytes,nbytes);
	memcpy(&lsm,val+1,sizeof(int));
	memcpy(&lk,val+1+sizeof(int),sizeof(int));
	memcpy(&lsk,val+1+2*sizeof(int),sizeof(int));

	sigm = (unsigned char *)malloc(lsm);
	key = (unsigned char *)malloc(lk);
	sigk = (unsigned char *)malloc(lsk);

	memcpy(sigm,val+1+3*sizeof(int),lsm);
	memcpy(key,val+1+3*sizeof(int)+lsm,lk);
	memcpy(sigk,val+1+3*sizeof(int)+lsm+lk,lsk);

	kdig = OPENSSL_malloc(SHA_DIGEST_LENGTH);
	kdig = SHA1(key,lk,kdig);
	ret = RSA_verify(NID_sha1,kdig,SHA_DIGEST_LENGTH,sigk,lsk,shared_key);
	if(ret != 1)
		return 0;
	free(kdig);
	kdig = OPENSSL_malloc(SHA_DIGEST_LENGTH);
	kdig = SHA1(pbytes,nbytes,kdig);
	cached_key = d2i_RSAPublicKey(NULL,&key,lk);
	ret = RSA_verify(NID_sha1,kdig,SHA_DIGEST_LENGTH,sigm,lsm,cached_key);
	return ret;
}

int sign_bytes(char *bytes, unsigned char *dest, int numbytes, RSA *local_key)
{
	int ret,s1,s2,size;
	int slen = -1;
	int slenk = -1;
	u_int8_t flag = 0;
	unsigned char *temp;
	unsigned char *key;
	unsigned char *kdig;

	temp = (unsigned char *)malloc(RSA_size(local_key));
	kdig = OPENSSL_malloc(SHA_DIGEST_LENGTH);
	kdig = SHA1(bytes,numbytes,kdig);
	ret = RSA_sign(NID_sha1,kdig,SHA_DIGEST_LENGTH,temp,&slen,local_key);
	free(kdig);
	if(ret == 0)
		return -1;
	s1 = RSA_size(local_key);
	memcpy(dest,&flag,1);
	memcpy(dest+1,&s1,sizeof(int));
	memcpy(dest+1+sizeof(int),temp,RSA_size(local_key));

	free(temp);
	return 1+sizeof(int)+RSA_size(local_key);
}

int verify_bytes(char *pbytes, int nbytes, char *val, RSA *cached_key)
{
	unsigned char *bytes,*sigm,*kdig;
	int lsm;
	int ret;

	bytes = (unsigned char *)malloc(nbytes);
	memcpy(bytes,pbytes,nbytes);
	memcpy(&lsm,val+1,sizeof(int));

	sigm = (unsigned char *)malloc(lsm);
	memcpy(sigm,val+1+sizeof(int),lsm);

	kdig = OPENSSL_malloc(SHA_DIGEST_LENGTH);
	kdig = SHA1(pbytes,nbytes,kdig);
	ret = RSA_verify(NID_sha1,kdig,SHA_DIGEST_LENGTH,sigm,lsm,cached_key);
	return ret;
}
