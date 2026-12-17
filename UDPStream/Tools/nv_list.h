#pragma once

#ifndef _NV_TYPES_
#include "nv_types.h"
#endif

enum LIST_TYPE: byte {
	COLLECTION = 0,
	COLLECTION_SORTED,
	UNIQUE,
	UNIQUE_SORTED,
	MAX_LIST_TYPES
};

template<typename KEY, LIST_TYPE LT = LIST_TYPE::COLLECTION>
struct nv_list {
	struct node {
		KEY Key;
		node* Next = nullptr;
		node* Prev = nullptr;
		node(KEY& key): Key(key) {}
	};

	node* Root = nullptr;
	node* End = nullptr;
	u64 Size = 0;

	nv_list() { Assert(LT < MAX_LIST_TYPES); }
	nv_list(nv_list& l) {
		for(auto i = l.Root; i; i = i->Next) Insert(i->Key);
	}
	~nv_list() { Clean(); }

	void Insert(KEY key) {
		InsertLast(key);
	}

	void InsertFirst(KEY key) {
		Size++;
		if(Root) {
			node* Parent = new node(key);
			Parent->Next = Root;
			Parent->Next->Prev = Parent;
			Root = Parent;
		} else {
			Root = End = new node(key);
		}
	}

	void InsertLast(KEY key) {
		Size++;
		if(Root) {
			End->Next = new node(key);
			End->Next->Prev = End;
			End = End->Next;
		} else {
			Root = End = new node(key);
		}
	}


	node* InsertReturn() {
		Size++;
		KEY key = {};
		if(Root) {
			End->Next = new node(key);
			End->Next->Prev = End;
			End = End->Next;
		} else {
			Root = End = new node(key);
		}
		return End;
	}

	node* InsertReturn(KEY key) {
		Size++;
		if(Root) {
			End->Next = new node(key);
			End->Next->Prev = End;
			End = End->Next;
		} else {
			Root = End = new node(key);
		}
		return End;
	}
	
	void Remove(KEY key) {
		node** This = &Root;
		
		node* Parent = nullptr;
		while(*This) {
			if((*This)->Key == key) {
				Size--;
				if(*This == End) {
					delete *This;
					*This = nullptr;
					End = Parent;
				} else {
					node* rem_this = (*This);
					(*This) = (*This)->Next;
					(*This)->Prev = Parent;
					delete rem_this;
				}
			} else {
				Parent = *This;
				This = &(*This)->Next;
			}
		}
	}

	void RemoveFirst() {
		if(Root) {
			Size--;
			node* This = Root;
			if(Root->Next) {
				Root = Root->Next;
				Root->Prev = nullptr;
			} else {
				Root = nullptr;
			}
			delete This;
		}
	}
	node* RemoveReturnFirst() {
		if(Root) {
			Size--;
			node* This = Root;
			if(Root->Next) {
				Root = Root->Next;
				Root->Prev = nullptr;
			} else {
				Root = End = nullptr;
			}
			return This;
		}
		return nullptr;
	}

	void RemoveLast() {
		if(End) {
			Size--;
			node* This = End;
			if(End->Prev) {
				End = End->Prev;
				End->Next = nullptr;
			} else {
				Root = End = nullptr;
			}
			delete This;
		}
	}
	node* RemoveReturnLast() {
		if(End) {
			Size--;
			node* This = End;
			if(End->Prev) {
				End = End->Prev;
				End->Next = nullptr;
			} else {
				End = nullptr;
			}
			return This;
		}
		return nullptr;
	}

	void Clean() {
		node* This = Root;
		Root = nullptr;
		End = nullptr;
		Size = 0;

		while(This) {
			node* That = This;
			This = This->Next;
			delete That;
		}
	}

	template<typename Fct, typename ...T>
	node* Find(Fct P, T... V) {
		node* This = Root;
		while(This && !P(This, V...)) This = This->Next;
		return This;
	}

	node* Find(KEY key) {
		node* This = Root;
		while(This && !(This->Key == key)) This = This->Next;
		return This;
	}
};

template<typename KEY>
struct nv_list < KEY, LIST_TYPE::COLLECTION_SORTED > {
	struct node {
		KEY Key;
		node* Next = nullptr;
		node(KEY& key): Key(key) {}
	};

	node* Root = nullptr;
	u64 Size = 0;

	nv_list() {}
	nv_list(nv_list& l) {
		for(auto i = l.Root; i; i = i->Next) Insert(i->Key);
	}
	~nv_list() { Clean(); }

	void Insert(KEY key) {
		if(Root) {
			node** This = &Root;

			while((*This) && (*This)->Key < key) This = &(*This)->Next;

			node* That = new node(key);
			That->Next = *This;
			*This = That;
		} else {
			Root = new node(key);
		}
		Size++;
	}

	void Remove(KEY key) {
		node** This = &Root;

		while(*This) {
			if((*This)->Key == key) {
				node* rem_this = (*This);
				(*This) = (*This)->Next;
				delete rem_this;
				Size--;
			} else
				This = &(*This)->Next;
		}
	}

	void RemoveFirst() {
		if(Root) {
			node* This = Root;
			Root = Root->Next;
			delete This;
			Size--;
		}
	}

	void Clean() {
		node* This = Root;
		Root = nullptr;
		Size = 0;

		while(This) {
			node* That = This;
			This = This->Next;
			delete That;
		}
	}

	template<typename Fct, typename ...T>
	node* Find(Fct P, T... V) {
		node* This = Root;
		while(This && !P(This, V...)) This = This->Next;
		return This;
	}

	node* Find(KEY key) {
		node* This = Root;
		while(This && !(This->Key == key)) This = This->Next;
		return This;
	}
};

template<typename KEY>
struct nv_list < KEY, LIST_TYPE::UNIQUE > {
	struct node {
		KEY Key;
		node* Next = nullptr;
		node(KEY& key): Key(key) {}
	};

	node* Root = nullptr;

	nv_list() {}
	nv_list(nv_list& l) {
		for(auto i = l.Root; i; i = i->Next) Insert(i->Key);
	}
	~nv_list() { Clean(); }

	void Insert(KEY key) {
		node** This = &Root;

		while(*This && !((*This)->Key == key)) This = &(*This)->Next;

		if(!*This) *This = new node(key);
	}

	// NOTE(Iulian): Can return nullptr if the node already exists
	node* InsertAndReturn(KEY key) {
		node** This = &Root;

		while(*This && !((*This)->Key == key)) This = &(*This)->Next;

		if(!*This) *This = new node(key);
		else return nullptr;

		return *This;
	}

	node* InsertOrReturn(KEY key) {
		node** This = &Root;

		while(*This && !((*This)->Key == key)) This = &(*This)->Next;

		if(!*This) *This = new node(key);

		return *This;
	}

	void Remove(KEY key) {
		node** This = &Root;

		while(*This && !((*This)->Key == key)) This = &(*This)->Next;

		if(*This) {
			node* rem_this = (*This);
			(*This) = (*This)->Next;
			delete rem_this;
		}
	}

	void Clean() {
		node* This = Root;
		Root = nullptr;

		while(This) {
			node* That = This;
			This = This->Next;
			delete That;
		}
	}

	template<typename Fct, typename ...T>
	node* Find(Fct P, T... V) {
		node* This = Root;
		while(This && !P(This, V...)) This = This->Next;
		return This;
	}

	node* Find(KEY key) {
		node* This = Root;
		while(This && !(This->Key == key)) {
			This = This->Next;
		}
		return This;
	}
};

template<typename KEY>
struct nv_list < KEY, LIST_TYPE::UNIQUE_SORTED > {
	struct node {
		KEY Key;
		node* Next = nullptr;
		node(KEY& key): Key(key) {}
	};

	node* Root = nullptr;

	nv_list() {}
	nv_list(nv_list& l) {
		for(auto i = l.Root; i; i = i->Next) Insert(i->Key);
	}
	~nv_list() { Clean(); }

	void Insert(KEY key) {
		if(Root) {
			node** This = &Root;

			while((*This) && (*This)->Key < key) This = &(*This)->Next;

			if(*This) {
				if(!((*This)->Key == key)) {
					node* That = new node(key);
					That->Next = *This;
					*This = That;
				}
			} else {
				*This = new node(key);
			}
		} else {
			Root = new node(key);
		}
	}

	void Remove(KEY key) {
		node** This = &Root;

		while(*This && !((*This)->Key == key)) This = &(*This)->Next;

		if(*This) {
			node* rem_this = (*This);
			(*This) = (*This)->Next;
			delete rem_this;
		}

	}

	void Clean() {
		node* This = Root;
		Root = nullptr;

		while(This) {
			node* That = This;
			This = This->Next;
			delete That;
		}
	}

	template<typename Fct, typename ...T>
	node* Find(Fct P, T... V) {
		node* This = Root;
		while(This && !P(This, V...)) This = This->Next;
		return This;
	}

	node* Find(KEY key) {
		node* This = Root;
		while(This && !(This->Key == key)) This = This->Next;
		return This;
	}
};