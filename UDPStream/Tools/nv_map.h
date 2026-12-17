#pragma once

#ifndef _NV_TYPES_
#include "nv_types.h"
#endif

template<class KEY, typename VALUE>
struct nv_map {
private:
	struct node {
		KEY Key;
		VALUE Value;

		node* Left = nullptr;
		node* Right = nullptr;

		node(KEY& key, VALUE& value): Key(key), Value(value) {}
	};

	node* Root = nullptr;

	void _insert(node* _node) {
		if(_node) {
			node** This = &Root;

			while(*This) {
				if(_node->Key < (*This)->Key) {
					This = &(*This)->Left;
				} else {
					This = &(*This)->Right;
				}
			}

			*This = _node;
		}
	}

	void _clean(node* _node) {
		if(_node) {
			_clean(_node->Left);
			_clean(_node->Right);
			delete _node;
		}
	}
public:

	~nv_map() { Clean(); }

	void Insert(KEY key, VALUE value) {
		node** This = &Root;

		while(*This) {
			if(key < (*This)->Key) {
				This = &(*This)->Left;
			} else {
				if(key == (*This)->Key) break;

				This = &(*This)->Right;
			}
		}
		if(*This) (*This)->Value = value;
		else *This = new node(key, value);
	}

	void Remove(KEY key) {
		node** This = &Root;

		while(*This) {
			if(key < (*This)->Key) {
				This = &(*This)->Left;
			} else {
				if(key == (*This)->Key) break;

				This = &(*This)->Right;
			}
		}

		if(*This) {
			node* ThatNode = *This;
			*This = nullptr;
			_insert(ThatNode->Left);
			_insert(ThatNode->Right);
			delete ThatNode;
		}
	}

	node* Find(KEY key) {
		node* This = Root;

		while(This) {
			if(key < This->Key) {
				This = This->Left;
			} else {
				if(key == This->Key) return This;
				This = This->Right;
			}
		}
		return nullptr;
	}

	void Clean() {
		node* This = Root;
		Root = nullptr;

		_clean(This);
	}
};